//! Offline novelty detection. Only numeric feature vectors cross the training boundary.
use crate::{
    Activity, Evidence, Finding, Message, Packet, Protocol, Rule, Watchlist, capture, detect,
};
use std::{
    collections::{HashMap, HashSet},
    io::{self, Read, Write},
    net::SocketAddr,
};

const VERSION: &str = "beacontrail-knn-v9";
const K: usize = 5;
const MIN_OBSERVATIONS: usize = 5;
const MIN_ROWS: usize = 20;
const MAX_ROWS: usize = 1024;
const MAX_ALERTS: usize = 25;
const HOST_SECONDS: u64 = 300;
const SERVICE_SECONDS: u64 = 1800;
const UDP_SECONDS: u64 = 7200;
const MIN_UDP_ROUNDS: usize = 4;
type Row = [f64; 18];
type Service = (SocketAddr, bool);
type TrainingRows = [Vec<Row>; 3];

const HOST: [&str; 18] = [
    "peers",
    "ports",
    "SYNs",
    "unanswered SYNs",
    "UDP packets",
    "payload bytes",
    "DNS queries",
    "NXDOMAINs",
    "max DNS label",
    "HTTP POSTs",
    "TLS hellos",
    "peak packets/s",
    "binary HTTP segments",
    "distinct DNS names",
    "SYNs carrying data",
    "ICMP packets",
    "IRC messages",
    "IP fragments",
];
const TIMING: [usize; 3] = [7, 8, 13];
const SERVICE: [&str; 18] = [
    "starts",
    "unanswered SYNs",
    "data packets",
    "payload bytes",
    "peak packets/s",
    "span in seconds",
    "small payloads",
    "start regularity %",
    "equal-size regularity %",
    "same-size sends",
    "HTTP POSTs",
    "TLS hellos",
    "binary HTTP segments",
    "paired regularity %",
    "SYNs carrying data",
    "source ports",
    "IRC messages",
    "initiator payload bytes",
];

#[derive(Debug)]
pub struct ModelStats {
    /// Counts in host, TCP service and UDP service order.
    pub training: [usize; 3],
    pub scored: [usize; 3],
    pub outliers: usize,
    pub shown: usize,
}

impl ModelStats {
    pub fn summary(&self) -> String {
        let note = if self.scored == [0; 3] {
            "\nNo windows could be scored by the available profiles."
        } else if self.training.contains(&0) {
            "\nProfiles with fewer than 20 training windows are disabled."
        } else {
            ""
        };
        format!(
            "ML · 5-nearest neighbors · host / TCP / UDP windows\nTraining {} / {} / {} · scored {} / {} / {} · {} outliers · {} shown{note}\nML flags differences from normal traffic. Verify each lead before attributing intent.",
            self.training[0],
            self.training[1],
            self.training[2],
            self.scored[0],
            self.scored[1],
            self.scored[2],
            self.outliers,
            self.shown
        )
    }
}

#[derive(Default)]
pub struct Trainer {
    rows: TrainingRows,
}

impl Trainer {
    pub fn add(&mut self, input: impl Read) -> io::Result<()> {
        let capture = capture::read_capture(input, &mut Watchlist::default(), true)?;
        let starts = detect::attempts(capture.events);
        let mut added = 0;
        windows(
            capture.observations.unwrap(),
            &starts,
            &capture.traffic.activity,
            |window, row| {
                self.rows[window.profile()].push(row);
                added += 1;
            },
        );
        if added == 0 {
            return Err(invalid(
                "No eligible host or service windows in training capture",
            ));
        }
        Ok(())
    }

    pub fn fit(self) -> io::Result<Baseline> {
        let rows = self.rows.map(|mut rows| {
            if rows.len() > MAX_ROWS {
                // Uniformly spaced examples bound scoring cost on long training captures.
                rows = (0..MAX_ROWS)
                    .map(|i| rows[i * rows.len() / MAX_ROWS])
                    .collect();
            }
            rows
        });
        Baseline::fit(rows)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub struct Baseline {
    profiles: [Option<Profile>; 3],
}

impl Baseline {
    fn fit(rows: TrainingRows) -> io::Result<Self> {
        if rows.iter().all(|r| r.len() < MIN_ROWS) {
            return Err(invalid(
                "Need at least 20 normal host or service windows. Supply more clean PCAPs.",
            ));
        }
        let [host, tcp, udp] = rows;
        Ok(Self {
            profiles: [
                (host.len() >= MIN_ROWS).then(|| Profile::fit(host, false)),
                (tcp.len() >= MIN_ROWS).then(|| Profile::fit(tcp, true)),
                (udp.len() >= MIN_ROWS).then(|| Profile::fit(udp, true)),
            ],
        })
    }

    pub fn counts(&self) -> [usize; 3] {
        self.profiles
            .each_ref()
            .map(|p| p.as_ref().map_or(0, |p| p.rows.len()))
    }

    pub fn write(&self, mut output: impl Write) -> io::Result<()> {
        let rows = self
            .profiles
            .each_ref()
            .map(|p| p.as_ref().map_or(&[][..], |p| p.rows.as_slice()));
        serde_json::to_writer(&mut output, &(VERSION, rows))?;
        output.flush()
    }

    pub fn read(input: impl Read) -> io::Result<Self> {
        let mut bytes = Vec::new();
        input.take(1_048_577).read_to_end(&mut bytes)?;
        if bytes.len() > 1_048_576 {
            return Err(invalid("Model exceeds 1 MiB"));
        }
        let (version, rows): (String, TrainingRows) = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("Invalid or outdated BeaconTrail model. Retrain with --train."))?;
        if version != VERSION
            || rows.iter().any(|r| {
                (!r.is_empty() && !(MIN_ROWS..=MAX_ROWS).contains(&r.len()))
                    || r.iter()
                        .flatten()
                        .any(|x| !(0.0..=1e16).contains(x) || x.fract() != 0.0)
            })
            || rows[1..]
                .iter()
                .flatten()
                .any(|row| TIMING.iter().any(|&i| row[i] > 100.0))
        {
            return Err(invalid("Unsupported or invalid BeaconTrail model"));
        }
        Self::fit(rows)
    }

    pub(crate) fn review(
        &self,
        rows: Vec<Packet>,
        starts: &[Evidence],
        activity: &[Activity],
        hits: &mut Vec<Finding>,
    ) -> ModelStats {
        let mut stats = ModelStats {
            training: self.counts(),
            scored: [0; 3],
            outliers: 0,
            shown: 0,
        };
        let mut best = HashMap::new();
        windows(rows, starts, activity, |window, row| {
            let service = window.endpoint.is_some();
            let scope = window.profile();
            let Some(profile) = &self.profiles[scope] else {
                return;
            };
            stats.scored[scope] += 1;
            let (distance, neighbors) = profile.nearest(row, None);
            if distance <= profile.cutoff {
                return;
            }
            stats.outliers += 1;
            let rank = distance / profile.cutoff;
            let (i, typical) = profile.explain(row, neighbors);
            let feature = match window.endpoint {
                None => HOST[i],
                Some((_, true)) if i == 7 => "UDP exchange regularity %",
                Some((_, true)) if i == 8 => "UDP send regularity %",
                _ => SERVICE[i],
            };
            let observed = row[i];
            let title = anomaly_title(feature, observed, typical, &window);
            let host = window.packets[0].src.ip();
            let id = (host, window.endpoint, title);
            if best.get(&id).is_some_and(|(score, _)| *score >= rank) {
                return;
            }
            let rule = Rule::Anomaly {
                host,
                service,
                title,
                feature,
                observed,
                typical,
                distance,
                cutoff: profile.cutoff,
            };
            let evidence = window.sample(feature, observed);
            best.insert(id, (rank, Finding::new(rule, evidence)));
        });
        let mut leads: Vec<_> = best.into_values().collect();
        leads.sort_unstable_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then_with(|| a.1.first().frame.cmp(&b.1.first().frame))
                .then_with(|| a.1.title().cmp(b.1.title()))
        });
        // Reserve a slot per behavior so a large scan cannot crowd out a separate beacon.
        if leads.len() > MAX_ALERTS {
            let mut seen = HashSet::new();
            let (mut first, rest): (Vec<_>, Vec<_>) = leads
                .into_iter()
                .partition(|(_, hit)| seen.insert(hit.title()));
            first.extend(rest);
            leads = first;
        }
        stats.shown = leads.len().min(MAX_ALERTS);
        hits.extend(leads.into_iter().take(MAX_ALERTS).map(|(_, hit)| hit));
        stats
    }
}

fn anomaly_title(feature: &str, observed: f64, typical: f64, window: &Window<'_>) -> &'static str {
    if observed <= typical {
        return "ML · Unusual traffic profile";
    }
    match feature {
        "start regularity %" | "equal-size regularity %"
            if observed >= 85.0 && window.repeated_exchanges =>
        {
            "ML · Possible C2 check-ins"
        }
        "paired regularity %" | "equal-size regularity %"
            if observed >= 85.0 && window.single_heartbeat() =>
        {
            "ML · Possible C2 check-ins"
        }
        "UDP exchange regularity %" if observed >= 85.0 => "ML · Possible C2 check-ins",
        "equal-size regularity %" | "paired regularity %" => "ML · Unusual TCP timing",
        "UDP send regularity %" | "UDP exchange regularity %" => "ML · Unusual UDP timing",
        "unanswered SYNs" if window.endpoint.is_none() && window.scan_pattern() => {
            "ML · Possible scan activity"
        }
        "start regularity %" | "unanswered SYNs"
            if window.endpoint.is_some() && window.failed >= MIN_OBSERVATIONS =>
        {
            "ML · Unusual TCP retries"
        }
        "start regularity %" | "ports" | "source ports" | "peers" | "unanswered SYNs" | "SYNs"
        | "starts" => "ML · Unusual connection activity",
        "DNS queries" | "NXDOMAINs" | "max DNS label" | "distinct DNS names" => {
            "ML · Unusual DNS activity"
        }
        "binary HTTP segments" => "ML · Unusual binary HTTP transfer",
        "IRC messages" => "ML · Unusual IRC activity",
        "ICMP packets" => "ML · Unusual ICMP activity",
        "IP fragments" => "ML · Unusual IP fragmentation",
        "initiator payload bytes" => "ML · Unusual upload volume",
        "TLS hellos" => "ML · Unusual TLS activity",
        "payload bytes" | "HTTP POSTs" => "ML · Unusual data transfer",
        "peak packets/s" | "UDP packets" => "ML · Unusual traffic burst",
        "SYNs carrying data" => "ML · Unusual TCP handshake payloads",
        _ => "ML · Unusual service activity",
    }
}

struct Profile {
    rows: Vec<Row>,
    transformed: Vec<Row>,
    service: bool,
    scale: Row,
    cutoff: f64,
}

impl Profile {
    fn transform(row: Row, service: bool) -> Row {
        let mut x = row.map(f64::ln_1p);
        // Keep the high end of bounded timing scores distinct from moderate regularity.
        if service {
            for i in TIMING {
                x[i] = row[i] / 10.0;
            }
        }
        x
    }

    fn fit(rows: Vec<Row>, service: bool) -> Self {
        let transformed: Vec<_> = rows
            .iter()
            .map(|&row| Self::transform(row, service))
            .collect();
        let n = transformed.len() as f64;
        let scale = std::array::from_fn(|i| {
            let mean = transformed.iter().map(|x| x[i]).sum::<f64>() / n;
            let variance = transformed
                .iter()
                .map(|x| (x[i] - mean).powi(2))
                .sum::<f64>()
                / n;
            variance.sqrt().max(0.5)
        });
        let mut model = Self {
            rows,
            transformed,
            service,
            scale,
            cutoff: 0.0,
        };
        // Leave each example out of its own neighborhood when calibrating the 99th percentile.
        let mut scores: Vec<_> = model
            .rows
            .iter()
            .enumerate()
            .map(|(i, &row)| model.nearest(row, Some(i)).0)
            .collect();
        scores.sort_unstable_by(f64::total_cmp);
        model.cutoff = scores[(scores.len() - 1) * 99 / 100].max(1.0);
        model
    }

    // Largest contribution to the squared distance across the same five neighbors.
    fn explain(&self, row: Row, neighbors: [(f64, usize); K]) -> (usize, f64) {
        let x = Self::transform(row, self.service);
        let contribution = |i: usize| {
            neighbors
                .iter()
                .map(|&(_, n)| ((x[i] - self.transformed[n][i]) / self.scale[i]).powi(2))
                .sum::<f64>()
        };
        let feature = (0..row.len())
            .max_by(|&a, &b| contribution(a).total_cmp(&contribution(b)))
            .unwrap();
        let typical = neighbors
            .iter()
            .map(|&(_, n)| self.rows[n][feature])
            .sum::<f64>()
            / K as f64;
        (feature, typical)
    }

    fn nearest(&self, row: Row, skip: Option<usize>) -> (f64, [(f64, usize); K]) {
        let x = Self::transform(row, self.service);
        let mut nearest = [(f64::INFINITY, 0); K];
        for (n, neighbor) in self.transformed.iter().enumerate() {
            if Some(n) == skip {
                continue;
            }
            let distance = (0..x.len())
                .map(|i| ((x[i] - neighbor[i]) / self.scale[i]).powi(2))
                .sum::<f64>();
            if distance < nearest[K - 1].0 {
                let pos = nearest.partition_point(|v| v.0 <= distance);
                nearest.copy_within(pos..K - 1, pos + 1);
                nearest[pos] = (distance, n);
            }
        }
        (
            (nearest.iter().map(|v| v.0).sum::<f64>() / K as f64).sqrt(),
            nearest,
        )
    }
}

struct Window<'a> {
    endpoint: Option<Service>,
    packets: &'a [Packet],
    errors: &'a [Packet],
    unanswered: &'a HashSet<u64>,
    initiated: &'a HashSet<u64>,
    messages: &'a HashMap<u64, &'a Message>,
    starts: usize,
    failed: usize,
    repeated_exchanges: bool,
    modal_size: usize,
    exchanges: &'a [Packet],
    peak_second: u64,
}

fn binary_http(message: &Message) -> bool {
    matches!(
        message,
        Message::Response {
            opaque_download: true,
            ..
        } | Message::Response { pe: true, .. }
            | Message::BinaryPrefix { .. }
    )
}

impl Window<'_> {
    fn profile(&self) -> usize {
        match self.endpoint {
            None => 0,
            Some((_, false)) => 1,
            Some((_, true)) => 2,
        }
    }

    fn single_heartbeat(&self) -> bool {
        self.exchanges.len() >= MIN_OBSERVATIONS
            && self.starts <= 1
            && self.exchanges[0].payload_len == self.modal_size
            && regularity(self.exchanges, MIN_OBSERVATIONS, |p| p.time) >= 85.0
            && self.exchanges.windows(2).all(|pair| {
                pair[0].src == pair[1].src
                    && pair[0].payload_len == pair[1].payload_len
                    && pair[0].tcp_sequence != pair[1].tcp_sequence
            })
    }

    fn scan_pattern(&self) -> bool {
        if self.failed * 2 < self.starts {
            return false;
        }
        let mut targets = HashSet::new();
        self.packets.iter().any(|p| {
            self.unanswered.contains(&p.frame)
                && targets.insert(p.dst)
                && targets.len() >= detect::UNANSWERED
        })
    }

    fn contributes(&self, p: &Packet, feature: &str, observed: f64) -> bool {
        let message = self.messages.get(&p.frame).copied();
        match feature {
            "SYNs carrying data" => handshake_data(p),
            "peak packets/s" => p.time.as_secs() == self.peak_second,
            "payload bytes" => p.payload_len > 0,
            "initiator payload bytes" => self.initiated.contains(&p.frame),
            "data packets" => p.protocol != Protocol::Tcp("SYN"),
            "small payloads" => p.protocol != Protocol::Tcp("SYN") && p.payload_len <= 256,
            "unanswered SYNs" => self.unanswered.contains(&p.frame),
            "starts" | "SYNs" | "start regularity %" => p.protocol == Protocol::Tcp("SYN"),
            "same-size sends" | "equal-size regularity %" | "UDP send regularity %" => {
                p.protocol != Protocol::Tcp("SYN")
                    && p.payload_len > 1
                    && p.payload_len == self.modal_size
            }
            "UDP packets" => p.protocol == Protocol::Udp,
            "ICMP packets" => p.is_icmp(),
            "IP fragments" => p.protocol == Protocol::Fragment,
            "IRC messages" => matches!(
                message,
                Some(Message::IrcUser | Message::IrcJoin | Message::IrcWelcome)
            ),
            "DNS queries" | "distinct DNS names" => {
                matches!(message, Some(Message::Dns { .. })) && p.dst.port() == 53
            }
            "max DNS label" => {
                matches!(message, Some(Message::Dns { name, .. }) if p.dst.port() == 53
                    && name.split('.').any(|label| label.len() == observed as usize))
            }
            "binary HTTP segments" => message.is_some_and(binary_http),
            "HTTP POSTs" => {
                matches!(message, Some(Message::Request { method, .. }) if method == "POST")
            }
            "TLS hellos" => matches!(message, Some(Message::Tls(_) | Message::TlsNoSni)),
            _ => true,
        }
    }

    fn sample(&self, feature: &str, observed: f64) -> Vec<Packet> {
        let packets = match feature {
            "NXDOMAINs" if !self.errors.is_empty() => self.errors,
            "paired regularity %" | "UDP exchange regularity %" if !self.exchanges.is_empty() => {
                self.exchanges
            }
            _ => self.packets,
        };
        let relevant = packets
            .iter()
            .filter(|p| self.contributes(p, feature, observed));
        let n = relevant.clone().count();
        if n == 0 {
            // A missing feature has no direct evidence. Show the surrounding traffic.
            return packets.iter().take(8).copied().collect();
        }
        let count = n.min(8);
        let mut sample = Vec::with_capacity(count);
        for (index, &packet) in relevant.enumerate() {
            if index == sample.len() * (n - 1) / (count - 1).max(1) {
                sample.push(packet);
            }
        }
        sample
    }
}

fn handshake_data(p: &Packet) -> bool {
    matches!(p.protocol, Protocol::Tcp("SYN" | "SYN-ACK")) && p.payload_len > 0
}

// Retain both directions for short exchanges, even when the server sends a greeting first.
fn tcp_directions(
    rows: &[Packet],
    unanswered: &HashSet<u64>,
) -> (HashSet<u64>, HashMap<u64, usize>) {
    struct Pending {
        start: Packet,
        sent: usize,
        received: bool,
    }
    let mut initiated = HashSet::new();
    let mut pending = HashMap::new();
    let mut replied = HashMap::new();
    for p in rows {
        if !matches!(p.protocol, Protocol::Tcp(_)) {
            continue;
        }
        let key = (p.src.min(p.dst), p.src.max(p.dst));
        match p.protocol {
            Protocol::Tcp("SYN") => {
                if unanswered.contains(&p.frame) {
                    pending.remove(&key);
                } else {
                    pending.insert(
                        key,
                        Pending {
                            start: *p,
                            sent: 0,
                            received: false,
                        },
                    );
                }
            }
            Protocol::Tcp("RST") => {
                pending.remove(&key);
            }
            Protocol::Tcp("SYN-ACK") => {}
            _ => {
                let Some(flow) = pending.get_mut(&key) else {
                    continue;
                };
                if p.src == flow.start.src {
                    initiated.insert(p.frame);
                    if flow.sent == 0 {
                        flow.sent = p.payload_len;
                    }
                } else {
                    flow.received = true;
                }
                if flow.received
                    && flow.sent > 0
                    && p.time - flow.start.time <= detect::REPLY_WINDOW
                {
                    replied.insert(flow.start.frame, flow.sent);
                }
            }
        }
    }
    (initiated, replied)
}

// Equal-sized TCP heartbeats and asymmetric UDP request/reply pairs.
fn paired_frames(rows: &[Packet]) -> HashSet<u64> {
    let mut last = HashMap::<_, Packet>::new();
    let mut paired = HashSet::new();
    for p in rows {
        if !p.has_ports() {
            continue;
        }
        let udp = p.protocol == Protocol::Udp;
        let key = (p.src.min(p.dst), p.src.max(p.dst), udp);
        if matches!(p.protocol, Protocol::Tcp("SYN" | "SYN-ACK" | "RST")) || p.payload_len == 0 {
            last.remove(&key);
            continue;
        }
        let Some(prev) = last.insert(key, *p) else {
            continue;
        };
        if p.time - prev.time > crate::streams::TURNAROUND {
            continue;
        }
        // A short request can span contiguous segments. Keep its first frame and time.
        if !udp
            && prev.src == p.src
            && prev.payload_len + p.payload_len <= 256
            && prev.tcp_sequence.wrapping_add(prev.payload_len as u32) == p.tcp_sequence
        {
            last.insert(
                key,
                Packet {
                    payload_len: prev.payload_len + p.payload_len,
                    ..prev
                },
            );
            continue;
        }
        let sizes_match = if udp {
            prev.payload_len != p.payload_len
        } else {
            prev.payload_len == p.payload_len
        };
        if prev.src == p.dst
            && (2..=256).contains(&prev.payload_len)
            && p.payload_len >= 2
            && sizes_match
        {
            paired.insert(prev.frame);
            if !udp {
                paired.insert(p.frame);
            }
            last.remove(&key);
        }
    }
    paired
}

fn windows(
    mut rows: Vec<Packet>,
    starts: &[Evidence],
    activity: &[Activity],
    mut visit: impl FnMut(Window<'_>, Row),
) {
    let unanswered: HashSet<_> = starts
        .iter()
        .filter(|s| s.reply.is_none())
        .map(|s| s.packet.frame)
        .collect();
    rows.extend(starts.iter().map(|s| s.packet));
    rows.sort_unstable_by_key(|p| (p.time, p.frame));
    // Ignore adjacent duplicate TCP observations from mirrored interfaces.
    rows.dedup_by(|b, a| {
        matches!(a.protocol, Protocol::Tcp(_))
            && a.protocol == b.protocol
            && a.src == b.src
            && a.dst == b.dst
            && a.tcp_sequence == b.tcp_sequence
            && a.payload_len == b.payload_len
            && b.time - a.time <= std::time::Duration::from_millis(1)
    });
    let origin = rows.first().map_or(0, |p| p.time.as_secs());
    let exchanges = paired_frames(&rows);
    let (initiated, replies) = tcp_directions(&rows, &unanswered);
    let mut dns_errors = HashMap::new();
    let mut messages = HashMap::new();
    for a in activity {
        let p = a.packet;
        if matches!(a.message, Message::Dns { failed: true, .. }) {
            dns_errors
                .entry((p.dst.ip(), p.time.as_secs() / HOST_SECONDS))
                .or_insert_with(Vec::new)
                .push(p);
        }
        messages.insert(p.frame, &a.message);
    }
    for replies in dns_errors.values_mut() {
        replies.sort_unstable_by_key(|p| (p.time, p.frame));
    }
    for service in [false, true] {
        if service {
            rows.retain(Packet::has_ports);
        }
        let key = |p: &Packet| {
            let endpoint = service.then_some((p.dst, p.protocol == Protocol::Udp));
            let bucket = match endpoint {
                None => p.time.as_secs() / HOST_SECONDS,
                Some((_, false)) => p.time.as_secs() / SERVICE_SECONDS,
                Some((_, true)) => (p.time.as_secs() - origin) / UDP_SECONDS,
            };
            (bucket, p.src.ip(), endpoint)
        };
        rows.sort_unstable_by_key(|p| (key(p), p.time, p.frame));
        for group in rows.chunk_by(|a, b| key(a) == key(b)) {
            let udp_service = service && group[0].protocol == Protocol::Udp;
            let minimum = if udp_service {
                MIN_UDP_ROUNDS
            } else {
                MIN_OBSERVATIONS
            };
            if group.len() < minimum {
                continue;
            }
            let (bucket, source, endpoint) = key(&group[0]);
            let mut syns = Vec::new();
            let mut data = 0usize;
            let mut modal_size = 0;
            let mut binary_segments = 0;
            let mut handshake_payloads = 0;
            let mut icmp = 0;
            let mut fragments = 0;
            let mut upload = 0u64;
            let mut irc = 0;
            let mut peak_second = 0;
            let mut paired = Vec::new();
            let mut peers = HashSet::new();
            let mut ports = HashSet::new();
            let mut sizes = HashMap::new();
            let mut names = HashSet::new();
            let (mut bytes, mut small, mut udp, mut failed) = (0u64, 0, 0, 0);
            let (mut dns, mut longest, mut posts, mut tls) = (0, 0, 0, 0);
            let (mut peak, mut second, mut count, mut same_size) = (0, 0, 0, 0);
            for p in group {
                let now = p.time.as_secs();
                if now != second {
                    second = now;
                    count = 0;
                }
                count += 1;
                if count > peak {
                    peak = count;
                    peak_second = now;
                }
                handshake_payloads += usize::from(handshake_data(p));
                bytes += p.payload_len as u64;
                if service {
                    ports.insert(p.src.port());
                    if initiated.contains(&p.frame) {
                        upload += p.payload_len as u64;
                    }
                } else {
                    peers.insert(p.dst.ip());
                    if p.is_icmp() {
                        icmp += 1;
                    } else if p.protocol == Protocol::Fragment {
                        fragments += 1;
                    } else {
                        ports.insert(p.dst.port());
                    }
                }
                if p.protocol == Protocol::Tcp("SYN") {
                    syns.push(p.time);
                    failed += usize::from(unanswered.contains(&p.frame));
                } else {
                    data += 1;
                    small += usize::from(p.payload_len <= 256);
                    udp += usize::from(p.protocol == Protocol::Udp);
                    if service && p.payload_len > 1 {
                        if exchanges.contains(&p.frame)
                            && !matches!(messages.get(&p.frame), Some(Message::Dns { .. }))
                        {
                            paired.push(*p);
                        }
                        let freq = sizes.entry(p.payload_len).or_insert(0);
                        *freq += 1;
                        if *freq > same_size {
                            same_size = *freq;
                            modal_size = p.payload_len;
                        }
                    }
                }
                match messages.get(&p.frame) {
                    Some(Message::Dns { name, .. }) if !service && p.dst.port() == 53 => {
                        names.insert(name);
                        dns += 1;
                        longest = longest.max(name.split('.').map(str::len).max().unwrap_or(0));
                    }
                    Some(m) if binary_http(m) => binary_segments += 1,
                    Some(Message::Request { method, .. }) if method == "POST" => posts += 1,
                    Some(Message::Tls(_) | Message::TlsNoSni) => tls += 1,
                    Some(Message::IrcUser | Message::IrcJoin | Message::IrcWelcome) => irc += 1,
                    _ => {}
                }
            }
            let errors = if service {
                &[][..]
            } else {
                dns_errors
                    .get(&(source, bucket))
                    .map_or(&[][..], Vec::as_slice)
            };
            let row = if service {
                let sends: Vec<_> = group
                    .iter()
                    .filter(|p| {
                        p.protocol != Protocol::Tcp("SYN")
                            && p.payload_len > 1
                            && p.payload_len == modal_size
                    })
                    .map(|p| p.time)
                    .collect();
                let span = group.last().unwrap().time - group[0].time;
                // For UDP, time distinct polling rounds across changing source ports.
                if udp_service {
                    paired.dedup_by(|b, a| (b.time - a.time).as_secs() < 30);
                    if paired
                        .iter()
                        .map(|p| p.src.port())
                        .collect::<HashSet<_>>()
                        .len()
                        < MIN_UDP_ROUNDS
                    {
                        paired.clear();
                    }
                }
                let exchange_score = regularity(&paired, minimum, |p| p.time);
                [
                    syns.len() as f64,
                    failed as f64,
                    data as f64,
                    bytes as f64,
                    peak as f64,
                    span.as_secs_f64().round(),
                    small as f64,
                    if udp_service {
                        exchange_score
                    } else {
                        regularity(&syns, MIN_OBSERVATIONS, |t| *t)
                    },
                    regularity(&sends, MIN_OBSERVATIONS, |t| *t),
                    same_size as f64,
                    posts as f64,
                    tls as f64,
                    binary_segments as f64,
                    if udp_service { 0.0 } else { exchange_score },
                    handshake_payloads as f64,
                    ports.len() as f64,
                    irc as f64,
                    upload as f64,
                ]
            } else {
                [
                    peers.len() as f64,
                    ports.len() as f64,
                    syns.len() as f64,
                    failed as f64,
                    udp as f64,
                    bytes as f64,
                    dns as f64,
                    errors.len() as f64,
                    longest as f64,
                    posts as f64,
                    tls as f64,
                    peak as f64,
                    binary_segments as f64,
                    names.len() as f64,
                    handshake_payloads as f64,
                    icmp as f64,
                    irc as f64,
                    fragments as f64,
                ]
            };
            visit(
                Window {
                    endpoint,
                    packets: group,
                    errors,
                    unanswered: &unanswered,
                    initiated: &initiated,
                    messages: &messages,
                    starts: syns.len(),
                    failed,
                    repeated_exchanges: service
                        && same_size >= MIN_OBSERVATIONS
                        && data <= 2 * syns.len()
                        && group
                            .iter()
                            .filter(|p| replies.get(&p.frame) == Some(&modal_size))
                            .count()
                            >= MIN_OBSERVATIONS,
                    modal_size,
                    exchanges: &paired,
                    peak_second,
                },
                row,
            );
        }
    }
}

// Count regularity on the whole series, including jitter. Ignore short packet trains.
fn regularity<T>(events: &[T], minimum: usize, time: impl Fn(&T) -> std::time::Duration) -> f64 {
    if events.len() < minimum {
        return 0.0;
    }
    detect::gap_stats(events, time).map_or(0.0, |(_, cv)| (100.0 * (1.0 - cv).max(0.0)).round())
}
