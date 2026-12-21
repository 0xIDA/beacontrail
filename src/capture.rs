use crate::{Watchlist, activity::Traffic};
use etherparse::{NetSlice, SlicedPacket, TcpSlice, TransportSlice};
use pcap_parser::{
    LegacyPcapReader, Linktype, PcapBlockOwned, PcapError, traits::PcapReaderIterator,
};
use std::{
    collections::{HashMap, HashSet},
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    time::Duration,
};

const BUFFER: usize = 1 << 20;
const MAX_EVENTS: usize = 500_000;
const MAX_HOSTS: usize = 100_000;
const PACKET_PREVIEW: usize = 10_000;
const MAX_CONVERSATIONS: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Tcp(&'static str),
    Udp,
    Icmp { kind: u8, code: u8 },
    Fragment,
}

#[derive(Clone, Copy, Debug)]
pub struct Packet {
    pub frame: u64,
    pub time: Duration,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub length: u32,
    pub payload_len: usize,
    pub protocol: Protocol,
    /// Zero for transports without a TCP sequence number.
    pub tcp_sequence: u32,
}

impl Packet {
    pub fn has_ports(&self) -> bool {
        matches!(self.protocol, Protocol::Tcp(_) | Protocol::Udp)
    }

    pub fn is_icmp(&self) -> bool {
        matches!(self.protocol, Protocol::Icmp { .. })
    }

    pub fn endpoints(&self) -> (String, String) {
        if self.has_ports() {
            (self.src.to_string(), self.dst.to_string())
        } else {
            (self.src.ip().to_string(), self.dst.ip().to_string())
        }
    }
}

/// Both directions of an IP pair, across ports, for one transport.
#[derive(Debug)]
pub struct Conversation {
    pub a: IpAddr,
    pub b: IpAddr,
    pub transport: &'static str,
    pub packets: u64,
    pub from_a: u64,
    pub from_b: u64,
}

impl Conversation {
    pub fn bytes(&self) -> u64 {
        self.from_a + self.from_b
    }

    pub fn filter(&self) -> String {
        let ip = if self.a.is_ipv4() { "ip" } else { "ipv6" };
        format!(
            "{} && (({ip}.src == {} && {ip}.dst == {}) || ({ip}.src == {} && {ip}.dst == {}))",
            self.transport, self.a, self.b, self.b, self.a
        )
    }
}

#[derive(Default)]
pub struct Stats {
    pub frames: u64,
    pub raw_ip: bool,
    pub start: Duration,
    pub end: Duration,
    pub hosts: usize,
    pub tcp: u64,
    pub udp: u64,
    pub icmp: u64,
    pub malformed: u64,
    pub fragments: u64,
    pub unsupported: u64,
    pub attempts: usize,
    pub replies: usize,
    pub conversations_limited: bool,
    pub segments_limited: bool,
    pub indicators: usize,
    pub ml: Option<crate::ModelStats>,
}

impl Stats {
    pub fn skipped(&self) -> u64 {
        self.malformed + self.fragments + self.unsupported
    }

    pub fn duration(&self) -> Duration {
        self.end - self.start
    }
}

pub(crate) struct Syn {
    pub packet: Packet,
    pub acknowledgment: Option<u32>,
}

#[derive(Default)]
pub(crate) struct Capture {
    pub stats: Stats,
    hosts: HashSet<IpAddr>,
    pub packets: Vec<Packet>,
    pub events: Vec<Syn>,
    pub traffic: Traffic,
    pub observations: Option<Vec<Packet>>,
    pub conversations: HashMap<(IpAddr, IpAddr, &'static str), Conversation>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn read_capture(
    mut input: impl Read,
    watchlist: &mut Watchlist,
    learn_features: bool,
) -> io::Result<Capture> {
    // LegacyPcapReader requires the entire global header on its first read.
    let mut header = [0; 24];
    input
        .read_exact(&mut header[..4])
        .map_err(|_| invalid("Missing PCAP header"))?;
    if header[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
        return Err(invalid(
            "PCAPNG input. Export as classic Ethernet or raw IP PCAP first.",
        ));
    }
    if header.starts_with(b"PK\x03\x04") {
        return Err(invalid("ZIP archive. Select the extracted .pcap file."));
    }
    input
        .read_exact(&mut header[4..])
        .map_err(|_| invalid("Truncated PCAP header"))?;
    let mut reader = LegacyPcapReader::new(BUFFER, header.as_slice().chain(input))
        .map_err(|_| invalid("Missing or invalid classic PCAP header"))?;
    let mut capture = Capture {
        observations: learn_features.then(Vec::new),
        ..Capture::default()
    };
    let mut nanos_per_tick = 1000u64;
    let mut snaplen = 0;
    loop {
        let (size, block) = match reader.next() {
            Ok(block) => block,
            Err(PcapError::Eof) => break,
            Err(PcapError::Incomplete(_)) => {
                reader
                    .refill()
                    .map_err(|_| io::Error::other("Failed to read PCAP"))?;
                continue;
            }
            Err(PcapError::BufferTooSmall) => {
                return Err(invalid("PCAP record exceeds 1 MiB buffer"));
            }
            Err(_) => return Err(invalid("Truncated or invalid PCAP record")),
        };
        match block {
            PcapBlockOwned::LegacyHeader(h) => {
                capture.stats.raw_ip = match Linktype(h.network.0 & 0xffff) {
                    Linktype::ETHERNET => false,
                    Linktype::RAW => true,
                    _ => {
                        return Err(invalid(
                            "Unsupported link type. Expected Ethernet or raw IP.",
                        ));
                    }
                };
                if (h.version_major, h.version_minor) != (2, 4)
                    || h.is_modified_format()
                    || h.snaplen == 0
                {
                    return Err(invalid(
                        "Expected a classic PCAP 2.4 header with a nonzero snaplen",
                    ));
                }
                snaplen = h.snaplen;
                if h.is_nanosecond_precision() {
                    nanos_per_tick = 1;
                }
            }
            PcapBlockOwned::Legacy(record) => {
                let nanos = u64::from(record.ts_usec) * nanos_per_tick;
                if nanos >= 1_000_000_000
                    || record.caplen > record.origlen
                    || record.caplen > snaplen
                {
                    return Err(invalid("Invalid PCAP timestamp or packet length"));
                }
                let time = Duration::new(record.ts_sec.into(), nanos as u32);
                capture.record(time, record.origlen, record.data, watchlist)?;
            }
            PcapBlockOwned::NG(_) => return Err(invalid("PCAPNG is unsupported")),
        }
        reader.consume(size);
    }
    capture.stats.hosts = capture.hosts.len();
    Ok(capture)
}

impl Capture {
    fn record(
        &mut self,
        time: Duration,
        length: u32,
        bytes: &[u8],
        watchlist: &mut Watchlist,
    ) -> io::Result<()> {
        let stats = &mut self.stats;
        if stats.frames == 0 || time < stats.start {
            stats.start = time;
        }
        stats.end = stats.end.max(time);
        stats.frames += 1;
        let decoded = if stats.raw_ip {
            SlicedPacket::from_ip(bytes)
        } else {
            SlicedPacket::from_ethernet(bytes)
        };
        let Ok(decoded) = decoded else {
            stats.malformed += 1;
            return Ok(());
        };
        let (src, dst, fragmented): (IpAddr, IpAddr, bool) = match decoded.net {
            Some(NetSlice::Ipv4(ip)) => (
                ip.header().source_addr().into(),
                ip.header().destination_addr().into(),
                ip.is_payload_fragmented(),
            ),
            Some(NetSlice::Ipv6(ip)) => (
                ip.header().source_addr().into(),
                ip.header().destination_addr().into(),
                ip.is_payload_fragmented(),
            ),
            _ => {
                stats.unsupported += 1;
                return Ok(());
            }
        };
        self.hosts.extend([src, dst]);
        if self.hosts.len() > MAX_HOSTS {
            return Err(invalid("Capture exceeds the 100,000 IP address limit"));
        }
        let frame = stats.frames;
        let packet = |source_port, dest_port, protocol, payload_len| Packet {
            frame,
            time,
            length,
            protocol,
            payload_len,
            tcp_sequence: 0,
            src: SocketAddr::new(src, source_port),
            dst: SocketAddr::new(dst, dest_port),
        };
        if fragmented {
            // A fragment has reliable IPs and timing, but no independently usable transport.
            stats.fragments += 1;
            return self.observe_ml(packet(0, 0, Protocol::Fragment, 0));
        }
        let current = match decoded.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                stats.tcp += 1;
                let mut row = packet(
                    tcp.source_port(),
                    tcp.destination_port(),
                    Protocol::Tcp(primary_flag(&tcp)),
                    tcp.payload().len(),
                );
                row.tcp_sequence = tcp.sequence_number();
                if tcp.syn() || tcp.rst() {
                    self.traffic.reset_stream(row);
                }
                if !tcp.payload().is_empty() || tcp.fin() {
                    self.traffic.inspect(row, tcp.payload())?;
                }
                if tcp.syn() && !tcp.rst() && !tcp.fin() {
                    if self.events.len() >= MAX_EVENTS {
                        return Err(invalid("Capture exceeds the 500,000 SYN event limit"));
                    }
                    self.events.push(Syn {
                        packet: row,
                        acknowledgment: tcp.ack().then(|| tcp.acknowledgment_number()),
                    });
                }
                row
            }
            Some(TransportSlice::Udp(udp)) => {
                stats.udp += 1;
                let row = packet(
                    udp.source_port(),
                    udp.destination_port(),
                    Protocol::Udp,
                    udp.payload().len(),
                );
                self.traffic.inspect(row, udp.payload())?;
                row
            }
            Some(TransportSlice::Icmpv4(icmp)) => {
                stats.icmp += 1;
                packet(
                    0,
                    0,
                    Protocol::Icmp {
                        kind: icmp.type_u8(),
                        code: icmp.code_u8(),
                    },
                    icmp.payload().len(),
                )
            }
            Some(TransportSlice::Icmpv6(icmp)) => {
                stats.icmp += 1;
                packet(
                    0,
                    0,
                    Protocol::Icmp {
                        kind: icmp.type_u8(),
                        code: icmp.code_u8(),
                    },
                    icmp.payload().len(),
                )
            }
            _ => {
                stats.unsupported += 1;
                return Ok(());
            }
        };
        if self.packets.len() < PACKET_PREVIEW {
            self.packets.push(current);
        }
        self.observe_conversation(current);
        watchlist.observe(current);
        self.observe_ml(current)
    }

    fn observe_ml(&mut self, current: Packet) -> io::Result<()> {
        // Initial SYNs are added after retry matching. SYN-ACKs can also carry data.
        if let Some(rows) = &mut self.observations
            && (!matches!(current.protocol, Protocol::Tcp(_)) || current.payload_len > 0)
            && current.protocol != Protocol::Tcp("SYN")
        {
            if rows.len() == 1_000_000 {
                return Err(io::Error::other(
                    "ML input exceeds 1,000,000 packet observations",
                ));
            }
            rows.push(current);
        }
        Ok(())
    }

    fn observe_conversation(&mut self, packet: Packet) {
        let (src, dst) = (packet.src.ip(), packet.dst.ip());
        let (a, b) = (src.min(dst), src.max(dst));
        let transport = match packet.protocol {
            Protocol::Tcp(_) => "tcp",
            Protocol::Udp => "udp",
            Protocol::Icmp { .. } if src.is_ipv6() => "icmpv6",
            Protocol::Icmp { .. } => "icmp",
            Protocol::Fragment => return,
        };
        let key = (a, b, transport);
        let pairs = &mut self.conversations;
        if pairs.len() >= MAX_CONVERSATIONS && !pairs.contains_key(&key) {
            self.stats.conversations_limited = true;
            return;
        }
        let pair = pairs.entry(key).or_insert(Conversation {
            a,
            b,
            transport,
            packets: 0,
            from_a: 0,
            from_b: 0,
        });
        pair.packets += 1;
        let bytes = if src == a {
            &mut pair.from_a
        } else {
            &mut pair.from_b
        };
        *bytes += u64::from(packet.length);
    }
}

fn primary_flag(tcp: &TcpSlice<'_>) -> &'static str {
    if tcp.rst() {
        "RST"
    } else if tcp.fin() {
        "FIN"
    } else if tcp.syn() && tcp.ack() {
        "SYN-ACK"
    } else if tcp.syn() {
        "SYN"
    } else if tcp.psh() {
        "PSH"
    } else if tcp.ack() {
        "ACK"
    } else {
        "—"
    }
}
