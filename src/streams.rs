//! Bidirectional TCP evidence. Keep lengths, sequence numbers and signature flags only.
use crate::{
    Activity, Evidence, Finding, Message, Packet, Rule,
    detect::{STARTS, cadence},
    intelligence::{
        BURST_SECS, CHAIN_SECS, CORRELATION_SECS, Downloads, MIN_TLS_GAP, SHORT_CV,
        preceding_download,
    },
};
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

pub(crate) const MAX_BYTES: usize = 512;
pub(crate) const RECONNECTS: usize = 4;
pub(crate) const TURNAROUND: Duration = Duration::from_secs(2);
pub(crate) const TLS_INTERVAL: Duration = Duration::from_secs(30);
pub(crate) const TLS_DRIFT: Duration = Duration::from_millis(500);
pub(crate) const LOOKUP_CV: f64 = 0.01;
pub(crate) const LOOKUP_GAP: f64 = 15.0;

pub(crate) struct Segment {
    p: Packet,
    signature: Option<Signature>,
}

#[derive(PartialEq, Eq)]
enum Signature {
    Rat,
    RdpRequest,
    RdpConfirm,
    Header(usize),
    FramedReply,
    TlsRecord,
    TlsPair,
    TlsWithAlert,
    Login(u64),
    Job(u64),
}

fn signature(data: &[u8]) -> Option<Signature> {
    if let [3, 0, hi, lo, length, kind, _, _, _, _, 0, tail @ ..] = data
        && usize::from(u16::from_be_bytes([*hi, *lo])) == data.len()
        && usize::from(*length) + 5 == data.len()
    {
        // X.224 alone is shared by several protocols. Require an RDP-specific cookie.
        match kind {
            0xe0 if tail.starts_with(b"Cookie: mstshash=")
                && tail
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .is_some_and(|end| {
                        matches!(&tail[end + 2..], [] | [1, _, 8, 0, _, _, _, _])
                    }) =>
            {
                return Some(Signature::RdpRequest);
            }
            0xd0 if matches!(tail, [] | [2, _, 8, 0, _, _, _, _]) => {
                return Some(Signature::RdpConfirm);
            }
            _ => {}
        }
    }
    if let [0, 0xff, a, b, c, d, body @ ..] = data {
        let size = u32::from_le_bytes([*a, *b, *c, *d]) as usize;
        return match body.len() {
            0 if (1..=MAX_BYTES).contains(&size) => Some(Signature::Header(size)),
            n if n > 0 && n == size => Some(Signature::FramedReply),
            _ => None,
        };
    }
    if let [23, 3, version @ 1..=3, hi, lo, body @ ..] = data {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        if len == 0 {
            return None;
        }
        return match body.get(len..)? {
            [] => Some(Signature::TlsRecord),
            [kind @ (21 | 23), 3, v, hi, lo, tail @ ..]
                if v == version
                    && !tail.is_empty()
                    && usize::from(u16::from_be_bytes([*hi, *lo])) == tail.len() =>
            {
                Some(if *kind == 21 {
                    Signature::TlsWithAlert
                } else {
                    Signature::TlsPair
                })
            }
            _ => None,
        };
    }
    if data.len() > 14
        && data.starts_with(b"aaaaabbbbb")
        && data[10..14] == (data.len() as u32).to_be_bytes()
    {
        return Some(Signature::Rat);
    }
    if !data.starts_with(b"{") {
        return None;
    }
    let msg: serde_json::Value = serde_json::from_slice(data).ok()?;
    if msg["jsonrpc"] != "2.0" || !msg["error"].is_null() {
        return None;
    }
    let id = msg["id"].as_u64()?;
    if msg["method"] == "login" && !msg["params"]["login"].as_str()?.is_empty() {
        return Some(Signature::Login(id));
    }
    let job = &msg["result"]["job"];
    let hex = |s: &str| {
        !s.is_empty() && s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit())
    };
    (msg["result"]["status"] == "OK"
        && !job["job_id"].as_str()?.is_empty()
        && hex(job["target"].as_str()?)
        && hex(job["blob"].as_str()?))
    .then_some(Signature::Job(id))
}

impl Segment {
    pub fn new(p: Packet, data: &[u8]) -> Self {
        Self {
            p,
            signature: signature(data),
        }
    }

    fn sockets(&self) -> (std::net::SocketAddr, std::net::SocketAddr) {
        (self.p.src.min(self.p.dst), self.p.src.max(self.p.dst))
    }

    fn follows(&self, prev: &Self) -> bool {
        self.p.src == prev.p.src
            && self.p.tcp_sequence == prev.p.tcp_sequence.wrapping_add(prev.p.payload_len as u32)
    }

    pub fn tls_record(&self) -> Option<Packet> {
        (self.signature == Some(Signature::TlsRecord)).then_some(self.p)
    }
}

fn framed_exchange(header: &Segment, body: &Segment, reply: &Segment) -> bool {
    header.signature == Some(Signature::Header(body.p.payload_len))
        && body.follows(header)
        && reply.signature == Some(Signature::FramedReply)
        && reply.p.src == header.p.dst
        && reply.p.dst == header.p.src
        && reply.p.time - header.p.time <= TURNAROUND
}

// Other messages can share the socket. Check each expected time against the original clock.
fn tls_heartbeat(hello: Packet, data: &[&Segment]) -> Option<Finding> {
    let mut records: Vec<_> = data
        .iter()
        .filter_map(|s| s.tls_record())
        .filter(|p| p.time > hello.time)
        .collect();
    let reply = *records
        .iter()
        .find(|p| p.src == hello.dst && p.dst == hello.src)?;
    records.retain(|p| p.src == hello.src && p.time > reply.time);
    records.sort_by_key(|p| p.payload_len);
    for group in records.chunk_by(|a, b| a.payload_len == b.payload_len) {
        'candidate: for (i, &[first, second]) in group.array_windows().enumerate() {
            let period = second.time - first.time;
            if period < TLS_INTERVAL {
                continue;
            }
            let mut ticks = [first; STARTS];
            ticks[1] = second;
            let rest = &group[i + 2..];
            for (n, tick) in ticks.iter_mut().enumerate().skip(2) {
                let expected = first.time + period * n as u32;
                let index = rest.partition_point(|p| p.time < expected - TLS_DRIFT);
                let Some(p) = rest.get(index).filter(|p| p.time <= expected + TLS_DRIFT) else {
                    continue 'candidate;
                };
                *tick = *p;
            }
            return Some(Finding::new(
                Rule::TlsHeartbeat {
                    period,
                    bytes: first.payload_len,
                },
                [hello, reply].into_iter().chain(ticks),
            ));
        }
    }
    None
}

// A short TLS session only qualifies with both the download and the IP lookup.
fn tls_callback(lookup: &Finding, downloads: &Downloads, data: &[&Segment]) -> Option<Finding> {
    let [get_ip, ip, hello] = lookup.evidence() else {
        return None;
    };
    let [get, pe] = preceding_download(downloads, get_ip.packet)?;
    let hello = hello.packet;
    if pe.src.ip() == ip.packet.src.ip() || pe.src.ip() == hello.dst.ip() {
        return None;
    }
    let [a, b, c, d] = data.array_windows().find(|[a, b, c, d]| {
        a.p.src == hello.src
            && b.p.src == hello.dst
            && (a.p.time, a.p.frame) > (hello.time, hello.frame)
            && d.p.time - hello.time <= Duration::from_secs(BURST_SECS)
            && d.p.time - pe.time <= Duration::from_secs(CHAIN_SECS)
            && b.p.time - a.p.time <= TURNAROUND
            && d.p.time - c.p.time <= TURNAROUND
            && c.follows(a)
            && d.follows(b)
            && [a, b, c, d].iter().all(|s| s.tls_record().is_some())
    })?;
    Some(Finding::new(
        Rule::PeTlsCallback,
        [get, pe, get_ip.packet, ip.packet, hello, a.p, b.p, c.p, d.p],
    ))
}

pub(crate) fn review(
    segments: &mut [Segment],
    activity: &[Activity],
    downloads: &Downloads,
    hits: &mut Vec<Finding>,
) {
    segments.sort_unstable_by_key(|s| (s.sockets(), s.p.time, s.p.frame));
    let mut hellos = HashMap::new();
    for event in activity {
        let p = event.packet;
        match event.message {
            Message::TlsNoSni => {
                hellos.insert((p.src, p.dst), p);
            }
            Message::Tls(_) => {
                hellos.remove(&(p.src, p.dst));
            }
            _ => {}
        }
    }
    let mut seen = HashSet::new();
    let lookup_frames: HashMap<_, _> = hits
        .iter()
        .enumerate()
        .filter(|(_, hit)| matches!(hit.rule, Rule::IpLookupThenContact { tls: true }))
        .map(|(i, hit)| (hit.evidence()[2].packet.frame, i))
        .collect();
    let mut pairs = Vec::new();
    let mut signatures = HashMap::new();
    let mut framed = HashMap::new();
    let mut rdp = HashMap::new();
    'flows: for flow in segments.chunk_by(|a, b| a.sockets() == b.sockets()) {
        if flow.len() < 2 {
            continue;
        }
        seen.clear();
        let mut data: Vec<_> = flow
            .iter()
            .filter(|s| seen.insert((s.p.src, s.p.tcp_sequence)))
            .collect();
        if let Some(window) = data.array_windows().find(|[h, b, r, h2, b2, r2]| {
            framed_exchange(h, b, r)
                && h2.follows(b)
                && r2.follows(r)
                && framed_exchange(h2, b2, r2)
                && h2.p.time - r.p.time <= TURNAROUND
        }) {
            let first = window[0].p;
            let entry = framed.entry((first.src.ip(), first.dst)).or_insert(*window);
            if (first.time, first.frame) < (entry[0].p.time, entry[0].p.frame) {
                *entry = *window;
            }
        }
        // A one-byte body can complete a framed message but is weak heartbeat evidence.
        data.retain(|s| s.p.payload_len > 1);
        let exchanges: Vec<_> = data
            .windows(2)
            .filter_map(|pair| {
                let (a, b) = (pair[0], pair[1]);
                (a.p.src == b.p.dst && a.p.dst == b.p.src && b.p.time - a.p.time <= TURNAROUND)
                    .then_some((a, b))
            })
            .collect();
        for &(a, b) in &exchanges {
            let mining = match (&a.signature, &b.signature) {
                (Some(Signature::RdpRequest), Some(Signature::RdpConfirm)) => {
                    rdp.entry((a.p.src, a.p.dst)).or_insert([a.p, b.p]);
                    continue;
                }
                (Some(Signature::Rat), Some(Signature::Rat)) => false,
                (Some(Signature::Login(id)), Some(Signature::Job(reply))) if id == reply => true,
                _ => continue,
            };
            let existing = signatures
                .entry((a.p.src.ip(), a.p.dst, mining))
                .or_insert([a.p, b.p]);
            if (a.p.time, a.p.frame) < (existing[0].time, existing[0].frame) {
                *existing = [a.p, b.p];
            }
            break;
        }
        if data.len() == 2 {
            pairs.extend(exchanges);
            continue;
        }
        for window in exchanges.windows(STARTS) {
            if window.windows(2).all(|w| {
                w[0].0.p.payload_len == w[1].0.p.payload_len
                    && w[1].0.follows(w[0].0)
                    && w[1].1.follows(w[0].1)
            }) && let Some((mean, cv)) = cadence(window, |(a, _)| a.p.time)
            {
                hits.push(Finding::new(
                    Rule::Heartbeat {
                        mean,
                        cv,
                        bytes: window[0].0.p.payload_len,
                    },
                    window.iter().flat_map(|(a, b)| [a.p, b.p]),
                ));
                continue 'flows;
            }
        }
        let (a, b) = flow[0].sockets();
        if let Some(&hello) = hellos.get(&(a, b)).or_else(|| hellos.get(&(b, a))) {
            // A split certificate can leave an unclassified tail before the first TLS record.
            if let [tail, sent, reply] = data.as_slice()
                && sent.p.src == hello.src
                && reply.p.src == hello.dst
                && sent.tls_record().is_some()
                && reply.tls_record().is_some()
                && reply.p.time - sent.p.time <= TURNAROUND
                && tail.p.src == hello.dst
                && tail.signature.is_none()
                && (tail.p.time, tail.p.frame) > (hello.time, hello.frame)
                && sent.p.time - hello.time <= Duration::from_secs(5)
            {
                pairs.push((*sent, *reply));
            }
            if let Some(&index) = lookup_frames.get(&hello.frame)
                && let Some(hit) = tls_callback(&hits[index], downloads, &data)
            {
                hits[index] = hit;
            }
            if data.len() > STARTS {
                hits.extend(tls_heartbeat(hello, &data));
            }
        }
    }
    if !rdp.is_empty() {
        for hit in hits.iter_mut() {
            if let Rule::Beacon { mean, cv } = hit.rule
                && let Some(evidence) = rdp_evidence(hit.evidence(), &rdp)
            {
                hit.rule = Rule::RdpReconnects { mean, cv };
                hit.evidence = evidence;
            }
        }
    }
    hits.extend(
        framed
            .into_values()
            .map(|window| Finding::new(Rule::BinaryChannel, window.iter().map(|s| s.p))),
    );
    hits.extend(signatures.into_iter().map(|((_, _, mining), pair)| {
        Finding::new(
            if mining {
                Rule::MiningJob
            } else {
                Rule::RatFraming
            },
            pair,
        )
    }));
    let mut lookups = HashMap::new();
    for (index, hit) in hits.iter().enumerate() {
        if matches!(hit.rule, Rule::IpLookupThenContact { tls: true }) {
            let hello = hit.evidence()[2].packet;
            lookups
                .entry((hello.src.ip(), hello.dst))
                .or_insert_with(Vec::new)
                .push((hello, index));
        }
    }
    // A short run needs stronger corroboration than timing alone.
    pairs.sort_unstable_by_key(|(a, _)| (a.p.src.ip(), a.p.dst, a.p.time, a.p.frame));
    for group in pairs.chunk_by(|(a, _), (b, _)| a.p.src.ip() == b.p.src.ip() && a.p.dst == b.p.dst)
    {
        // Fixed-size replies can corroborate a short cadence even when request sizes vary.
        let mut sessions = Vec::new();
        for &(a, b) in group {
            if let Some(&hello) = hellos.get(&(a.p.src, a.p.dst))
                && (hello.time, hello.frame) < (a.p.time, a.p.frame)
                && a.p.time - hello.time <= Duration::from_secs(5)
                && matches!(a.signature, Some(Signature::TlsRecord | Signature::TlsPair))
                && matches!(
                    b.signature,
                    Some(Signature::TlsRecord | Signature::TlsWithAlert)
                )
            {
                sessions.push([hello, a.p, b.p]);
            }
        }
        sessions.sort_unstable_by_key(|s| (s[0].time, s[0].frame));
        if let Some(hit) = sessions.windows(RECONNECTS).find_map(|w| {
            let (mean, cv) = cadence(w, |s| s[0].time)?;
            let bytes = w[0][2].payload_len;
            (mean >= MIN_TLS_GAP as f64
                && cv <= SHORT_CV
                && w.iter().all(|s| s[2].payload_len == bytes)
                && w.iter()
                    .map(|s| s[0].src.port())
                    .collect::<HashSet<_>>()
                    .len()
                    == RECONNECTS)
                .then(|| {
                    Finding::new(
                        Rule::TlsCheckins { mean, cv, bytes },
                        w.iter().flatten().copied(),
                    )
                })
        }) {
            hits.push(hit);
            continue;
        }
        if let Some(history) = lookups.get(&(group[0].0.p.src.ip(), group[0].0.p.dst))
            && let Some((index, hit)) = sessions.windows(3).find_map(|w| {
                let [first, sent, reply] = w[0];
                let i = history
                    .partition_point(|(p, _)| (p.time, p.frame) <= (first.time, first.frame));
                let &(initial, index) = history[..i].last()?;
                let lookup = hits[index].evidence();
                let (mean, cv) = cadence(w, |s| s[0].time)?;
                if w[2][2].time - lookup[1].packet.time > Duration::from_secs(CORRELATION_SECS)
                    || mean < LOOKUP_GAP
                    || cv > LOOKUP_CV
                    || !w.iter().all(|s| {
                        s[1].payload_len == sent.payload_len
                            && s[2].payload_len == reply.payload_len
                    })
                {
                    return None;
                }
                let context = if initial.frame == first.frame {
                    &lookup[..2]
                } else {
                    lookup
                };
                Some((
                    index,
                    Finding::new(
                        Rule::LookupTlsCheckins { mean, cv },
                        context
                            .iter()
                            .map(|e| e.packet)
                            .chain(w.iter().flatten().copied()),
                    ),
                ))
            })
        {
            hits[index] = hit;
            continue;
        }
        if let [first, _, last] = sessions.as_slice()
            && let Some([get, pe]) = preceding_download(downloads, first[0])
            && pe.src.ip() != first[0].dst.ip()
            && last[2].time - pe.time <= Duration::from_secs(CORRELATION_SECS)
            && sessions.iter().all(|s| {
                s[0].payload_len == first[0].payload_len && s[2].payload_len == first[2].payload_len
            })
            && let Some((mean, cv)) = cadence(&sessions, |s| s[0].time)
            && mean >= MIN_TLS_GAP as f64
            && cv <= SHORT_CV
        {
            hits.push(Finding::new(
                Rule::PeTlsCheckins { mean, cv },
                [get, pe].into_iter().chain(sessions.into_iter().flatten()),
            ));
            continue;
        }
        for window in group.windows(RECONNECTS) {
            let (first, second) = window[0];
            if window.iter().all(|(a, b)| {
                a.p.payload_len == first.p.payload_len && b.p.payload_len == second.p.payload_len
            }) && let Some((mean, cv)) = cadence(window, |(a, _)| a.p.time)
            {
                hits.push(Finding::new(
                    Rule::Reconnect {
                        mean,
                        cv,
                        sent: first.p.payload_len,
                        received: second.p.payload_len,
                    },
                    window.iter().flat_map(|(a, b)| [a.p, b.p]),
                ));
                break;
            }
        }
    }
}

fn rdp_evidence(
    starts: &[Evidence],
    sessions: &HashMap<(std::net::SocketAddr, std::net::SocketAddr), [Packet; 2]>,
) -> Option<Vec<Evidence>> {
    let mut evidence = Vec::new();
    for &syn in starts {
        let p = syn.packet;
        let &[request, confirm] = sessions.get(&(p.src, p.dst))?;
        if request.frame <= syn.reply?
            || request.time < p.time
            || confirm.time - p.time > TURNAROUND
        {
            return None;
        }
        evidence.push(syn);
        evidence.extend([request, confirm].map(|packet| Evidence {
            packet,
            reply: None,
        }));
    }
    evidence.sort_unstable_by_key(|e| (e.packet.time, e.packet.frame));
    Some(evidence)
}
