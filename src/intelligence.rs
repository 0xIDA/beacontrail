use crate::{
    Activity, Evidence, FileKind, Finding, HexField, Message, Packet, Rule,
    activity::{REDACTED, Traffic, program_extension, script_extension},
    detect::{self, MAX_CV, STARTS, cadence},
    streams::{self, Segment, TURNAROUND},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    time::Duration,
};

pub(crate) const CHAIN_SECS: u64 = 120;
pub(crate) const FANOUT_HOSTS: usize = 64;
pub(crate) const FANOUT_SECS: u64 = 5;
pub(crate) const POSTS: usize = 3;
pub(crate) const POST_SECS: u64 = 300;
pub(crate) const FAILURES: usize = 12;
pub(crate) const DNS_SECS: u64 = 60;
pub(crate) const TLS_STARTS: usize = 6;
pub(crate) const SHORT_RUN: usize = 4;
pub(crate) const HEX_EXCHANGES: usize = 5;
pub(crate) const CALLBACK_GETS: usize = 6;
pub(crate) const SHORT_CV: f64 = 0.03;
pub(crate) const CHECKIN_CV: f64 = 0.05;
pub(crate) const CORRELATION_SECS: u64 = 3600;
pub(crate) const MIN_TLS_PERIOD: f64 = 30.0;
pub(crate) const GAP_TOLERANCE: f64 = 0.10;
pub(crate) const TLS_PEERS: usize = 3;
pub(crate) const TLS_SECS: u64 = 600;
pub(crate) const LOOKUP_SECS: u64 = 10;
pub(crate) const SESSION_SECS: u64 = 10;
pub(crate) const TLS_BURST: usize = 4;
pub(crate) const BURST_SECS: u64 = 30;
pub(crate) const TLS_ROUNDS: usize = 4;
pub(crate) const ROUND_SECS: u64 = 10;
pub(crate) const MAX_ROUND_SECS: u64 = 30;
pub(crate) const CYCLES: usize = 3;
pub(crate) const MIN_TLS_GAP: u64 = 60;
pub(crate) const HTTP_PEERS: usize = 6;
pub(crate) const UPLOAD_PEERS: usize = 4;
pub(crate) const LARGE_POST: u64 = 64 * 1024;
pub(crate) const LARGE_TEXT: u64 = 64 * 1024;
pub(crate) const POST_PEERS: usize = 6;
pub(crate) const ROTATION_SECS: u64 = 60;
pub(crate) const BURST_POSTS: usize = 8;
pub(crate) const POST_BURST_SECS: u64 = 10;
pub(crate) const POST_FANOUT_HOSTS: usize = 16;
pub(crate) const MIN_POST_PERIOD: f64 = 60.0;
pub(crate) const UNTYPED_BYTES: u64 = 256 * 1024;
pub(crate) const PE_ROUNDS: usize = 3;
pub(crate) const CALLBACK_PORTS: usize = 3;
pub(crate) const CALLBACK_SECS: u64 = 600;

pub(crate) type Downloads = HashMap<IpAddr, Vec<[Packet; 2]>>;

pub(crate) fn preceding_download(downloads: &Downloads, start: Packet) -> Option<[Packet; 2]> {
    let history = downloads.get(&start.src.ip())?;
    let before = history.partition_point(|[_, pe]| (pe.time, pe.frame) < (start.time, start.frame));
    history[..before].last().copied()
}

pub(crate) fn review(
    traffic: &mut Traffic,
    attempts: Vec<Evidence>,
    hits: &mut Vec<Finding>,
) -> Option<String> {
    let mut seen = HashSet::new();
    let tcp: Vec<_> = traffic
        .activity
        .iter()
        .filter(|a| {
            !matches!(a.message, Message::Dns { .. })
                && seen.insert((a.packet.src, a.packet.dst, a.packet.tcp_sequence))
        })
        .collect();
    review_uploads(&tcp, hits);
    let downloads = review_web(&tcp, hits);
    review_callback_ports(&attempts, &downloads, hits);
    review_irc(&tcp, &downloads, hits);
    let tls_note = review_tls(&tcp, &traffic.segments, &downloads, hits);
    review_dns(&traffic.activity, hits);
    review_udp(&mut traffic.udp, &downloads, hits);
    hits.extend(detect::findings(attempts));
    streams::review(&mut traffic.segments, &traffic.activity, &downloads, hits);
    tls_note.or_else(|| {
        tcp.iter().find_map(|event| match &event.message {
            Message::Request { method, host, .. } if method == "POST" && !host.is_empty() => {
                Some(format!(
                    "Frame #{} · POST to {host}. Check the reply.",
                    event.packet.frame
                ))
            }
            Message::Response {
                status: code @ (301..=303 | 307 | 308),
                ..
            } => Some(format!(
                "Frame #{} · HTTP {code} redirect. Check the next host.",
                event.packet.frame
            )),
            _ => None,
        })
    })
}

fn review_callback_ports(attempts: &[Evidence], downloads: &Downloads, hits: &mut Vec<Finding>) {
    if downloads.is_empty() {
        return;
    }
    let mut peers = HashMap::<_, Vec<Evidence>>::new();
    for &start in attempts {
        let p = start.packet;
        if start.reply.is_none() || p.dst.port() <= 1023 || !downloads.contains_key(&p.src.ip()) {
            continue;
        }
        let recent = peers.entry((p.src.ip(), p.dst.ip())).or_default();
        if recent.len() == CALLBACK_PORTS {
            continue;
        }
        recent.retain(|e| {
            e.packet.dst != p.dst && p.time - e.packet.time <= Duration::from_secs(BURST_SECS)
        });
        recent.push(start);
        if recent.len() == CALLBACK_PORTS {
            if let Some([get, pe]) = preceding_download(downloads, recent[0].packet)
                && pe.src.ip() != p.dst.ip()
                && p.time - pe.time <= Duration::from_secs(CHAIN_SECS)
            {
                let mut hit = Finding::new(Rule::PeCallbackPorts, [get, pe]);
                hit.evidence.extend_from_slice(recent);
                hits.push(hit);
            } else {
                recent.remove(0);
            }
        }
    }
}

fn review_irc(activity: &[&Activity], downloads: &Downloads, hits: &mut Vec<Finding>) {
    let mut sessions = HashMap::new();
    let mut reported = HashSet::new();
    for event in activity {
        let p = event.packet;
        match event.message {
            Message::IrcUser => {
                sessions.insert((p.src, p.dst), (p, None));
            }
            Message::IrcWelcome => {
                if let Some((_, welcome)) = sessions.get_mut(&(p.dst, p.src)) {
                    *welcome = Some(p);
                }
            }
            Message::IrcJoin => {
                if let Some((user, Some(welcome))) = sessions.remove(&(p.src, p.dst))
                    && p.time - user.time <= Duration::from_secs(SESSION_SECS)
                    && let Some([get, pe]) = preceding_download(downloads, user)
                    && p.time - pe.time <= Duration::from_secs(CHAIN_SECS)
                    && reported.insert((pe.frame, p.dst))
                {
                    hits.push(Finding::new(Rule::PeThenIrc, [get, pe, user, welcome, p]));
                }
            }
            _ => {}
        }
    }
}

fn file_kind(name: &str, mime: &str, pe: bool, attachment: bool) -> Option<FileKind> {
    if pe {
        return Some(FileKind::pe(mime));
    }
    if mime.eq_ignore_ascii_case("application/x-msdownload") {
        return Some(FileKind::ProgramMime);
    }
    let ext = name
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        ext if attachment && script_extension(ext) => Some(FileKind::Script),
        ext if program_extension(ext) => Some(FileKind::Program),
        "doc" | "docm" | "docx" | "xls" | "xlsx" | "xlsm" | "ppt" | "pptm" | "pptx" | "rtf" => {
            Some(FileKind::Office)
        }
        _ if mime.eq_ignore_ascii_case("application/msword")
            || mime.eq_ignore_ascii_case("application/vnd.ms-excel") =>
        {
            Some(FileKind::Office)
        }
        _ => None,
    }
}

fn onion_gateway(name: &str) -> bool {
    let Some((id, suffix)) = name.trim_end_matches('.').split_once(".onion.") else {
        return false;
    };
    let label = id.rsplit('.').next().unwrap_or_default();
    !suffix.is_empty()
        && !suffix.contains('.')
        && matches!(label.len(), 16 | 56)
        && label
            .bytes()
            .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
}

fn numeric_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok() || host.parse::<SocketAddr>().is_ok()
}

fn review_uploads(activity: &[&Activity], hits: &mut Vec<Finding>) {
    let mut groups = HashMap::<_, Vec<(&str, Packet)>>::new();
    let mut fanout = HashMap::<_, Vec<(&str, Packet)>>::new();
    let mut pairs = HashMap::<_, (u64, [Packet; 2])>::new();
    let mut reported = HashSet::new();
    for event in activity {
        let Message::Request {
            method,
            host,
            name,
            size: Some(size),
            binary,
            form,
            ..
        } = &event.message
        else {
            continue;
        };
        if method != "POST"
            || (*size < LARGE_POST && !binary && !form)
            || name == REDACTED
            || host == REDACTED
            || numeric_host(host)
        {
            continue;
        }
        let domain = host
            .split(':')
            .next()
            .unwrap_or_default()
            .trim_end_matches('.');
        if !domain.contains('.') || domain.parse::<IpAddr>().is_ok() {
            continue;
        }
        let p = event.packet;
        if *binary || *form {
            let recent = fanout
                .entry((p.src.ip(), p.dst.port(), name, *form))
                .or_default();
            if recent.len() < POST_FANOUT_HOSTS {
                recent.retain(|(h, prev)| {
                    *h != domain
                        && prev.dst.ip() != p.dst.ip()
                        && p.time - prev.time <= Duration::from_secs(POST_BURST_SECS)
                });
                recent.push((domain, p));
                if recent.len() == POST_FANOUT_HOSTS {
                    hits.push(Finding::new(
                        if *form {
                            Rule::FormFanout
                        } else {
                            Rule::BinaryFanout
                        },
                        recent.iter().map(|(_, p)| *p),
                    ));
                }
            }
        }
        if *size < LARGE_POST {
            continue;
        }
        let recent = groups.entry((p.src.ip(), name, *size)).or_default();
        if recent.len() == UPLOAD_PEERS {
            continue;
        }
        recent.retain(|(h, prev)| {
            *h != domain
                && prev.dst.ip() != p.dst.ip()
                && p.time - prev.time <= Duration::from_secs(POST_SECS)
        });
        // Two destinations can repeat the same upload pattern at a different size.
        if let Some(&(other, prev)) = recent.last()
            && p.time - prev.time <= Duration::from_secs(SESSION_SECS)
        {
            let hosts = [(other, prev.dst.ip()), (domain, p.dst.ip())];
            let key = (
                p.src.ip(),
                name,
                hosts[0].min(hosts[1]),
                hosts[0].max(hosts[1]),
            );
            if let Some(&(prior, [a, b])) = pairs.get(&key)
                && prior != *size
                && prev.time > b.time
                && p.time - a.time <= Duration::from_secs(CORRELATION_SECS)
                && reported.insert(key)
            {
                hits.push(Finding::new(
                    Rule::PairedUploads { prior, size: *size },
                    [a, b, prev, p],
                ));
            }
            pairs.insert(key, (*size, [prev, p]));
        }
        recent.push((domain, p));
        if recent.len() == UPLOAD_PEERS {
            hits.push(Finding::new(
                Rule::RepeatedUpload { size: *size },
                recent.iter().map(|(_, p)| *p),
            ));
        }
    }
}

fn http_polling(
    requests: &[&Activity],
    after_lookup: &mut HashMap<u64, [Packet; 3]>,
) -> Option<Finding> {
    for window in requests.windows(STARTS) {
        if let Some((mean, cv)) = cadence(window, |a| a.packet.time) {
            return Some(Finding::new(
                Rule::HttpPolling { mean, cv },
                window.iter().map(|a| a.packet),
            ));
        }
    }
    // Short series need independent context before timing is useful.
    let mut prior_binary = None;
    for window in requests.windows(SHORT_RUN) {
        let first = window[0];
        let Message::Request {
            method,
            host,
            binary,
            size: Some(size),
            ..
        } = &first.message
        else {
            continue;
        };
        if method != "POST" || host.is_empty() {
            return None;
        }
        if *binary {
            prior_binary = Some(first.packet);
        }
        let context = prior_binary
            .filter(|p: &Packet| first.packet.time - p.time <= Duration::from_secs(POST_SECS));
        if *size > 0
            && window.iter().all(|a| {
                a.packet.payload_len == first.packet.payload_len
                    && matches!(a.message, Message::Request { size: Some(n), .. } if n == *size)
            })
            && let Some((mean, cv)) = cadence(window, |a| a.packet.time)
            && mean >= MIN_POST_PERIOD
            && cv <= SHORT_CV
        {
            if !numeric_host(host) && context.is_none() {
                if window
                    .iter()
                    .map(|a| a.packet.src.port())
                    .collect::<HashSet<_>>()
                    .len()
                    != SHORT_RUN
                {
                    continue;
                }
                let Some([get, response, _]) = after_lookup.remove(&first.packet.frame) else {
                    continue;
                };
                return Some(Finding::new(
                    Rule::LookupPolling {
                        mean,
                        cv,
                        size: *size,
                    },
                    [get, response]
                        .into_iter()
                        .chain(window.iter().map(|a| a.packet)),
                ));
            }
            return Some(Finding::new(
                Rule::PostPolling {
                    mean,
                    cv,
                    size: *size,
                },
                context
                    .filter(|p| !numeric_host(host) && p.frame != first.packet.frame)
                    .into_iter()
                    .chain(window.iter().map(|a| a.packet)),
            ));
        }
    }
    None
}

// Prefer paired evidence over a request-only timing match.
fn checkins(requests: &[&Activity], replies: &HashMap<u64, &Activity>) -> Option<Finding> {
    if requests.len() < SHORT_RUN {
        return None;
    }
    let mut by_size = HashMap::<_, Vec<[Packet; 2]>>::new();
    let mut exchanges = Vec::new();
    for request in requests {
        let Message::Request {
            size: Some(size @ 1..),
            ..
        } = request.message
        else {
            continue;
        };
        let Some(reply) = replies.get(&request.packet.frame) else {
            continue;
        };
        let Message::Response {
            status: 200,
            ref mime,
            small_html,
            ..
        } = reply.message
        else {
            continue;
        };
        let pair = [request.packet, reply.packet];
        if !mime.eq_ignore_ascii_case("text/html") || pair[1].time - pair[0].time > TURNAROUND {
            continue;
        }
        exchanges.push((pair, size, small_html));
        if let Some(bytes) = small_html {
            let group = by_size
                .entry((size, bytes, pair[0].payload_len))
                .or_default();
            group.push(pair);
            if let Some(w) = group.last_chunk::<6>()
                && separate_connections(w)
                && let Some((mean, cv)) = cadence(w, |[p, _]| p.time)
                && mean >= MIN_POST_PERIOD
                && cv <= SHORT_CV
            {
                return Some(Finding::new(
                    Rule::Checkins {
                        mean,
                        cv,
                        size,
                        bytes,
                    },
                    w.iter().flatten().copied(),
                ));
            }
        }
    }
    for w in exchanges.windows(SHORT_RUN) {
        let (initial, prior, _) = w[0];
        let (first, size, Some(bytes)) = w[1] else {
            continue;
        };
        let pairs: [_; SHORT_RUN] = std::array::from_fn(|i| w[i].0);
        if (prior > size || initial[1].payload_len >= 2 * first[1].payload_len)
            && w[1..].iter().all(|(pair, n, len)| {
                *n == size && *len == Some(bytes) && pair[0].payload_len == first[0].payload_len
            })
            && separate_connections(&pairs)
            && let Some((mean, cv)) = cadence(&pairs, |[p, _]| p.time)
            && mean >= MIN_POST_PERIOD
            && cv <= CHECKIN_CV
        {
            return Some(Finding::new(
                Rule::Checkins {
                    mean,
                    cv,
                    size,
                    bytes,
                },
                pairs.into_iter().flatten(),
            ));
        }
    }
    None
}

fn review_post_replies(size: u64, pairs: &mut [[Packet; 2]], hits: &mut Vec<Finding>) {
    // Concurrent connections can return replies in a different order.
    pairs.sort_unstable_by_key(|[req, _]| (req.time, req.frame));
    for window in pairs.windows(POST_PEERS) {
        if window[POST_PEERS - 1][1].time - window[0][0].time <= Duration::from_secs(ROTATION_SECS)
            && sequential(window)
            && window
                .iter()
                .map(|[req, _]| req.dst.ip())
                .collect::<HashSet<_>>()
                .len()
                == POST_PEERS
        {
            hits.push(Finding::new(
                Rule::PostRotation { size },
                window.iter().flatten().copied(),
            ));
            break;
        }
    }
    if size < 1024 {
        return;
    }
    for window in pairs.windows(BURST_POSTS) {
        if window.iter().all(|[req, res]| {
            req.dst == window[0][0].dst
                && res.time - window[0][0].time <= Duration::from_secs(POST_BURST_SECS)
        }) && window
            .iter()
            .map(|[req, _]| req.src.port())
            .collect::<HashSet<_>>()
            .len()
            >= 3
        {
            let mut evidence: Vec<_> = window.iter().flatten().copied().collect();
            evidence.sort_unstable_by_key(|p| (p.time, p.frame));
            hits.push(Finding::new(Rule::PostBurst { size }, evidence));
            break;
        }
    }
}

fn sequential(pairs: &[[Packet; 2]]) -> bool {
    pairs.windows(2).all(|w| {
        let (reply, next) = (w[0][1], w[1][0]);
        (reply.time, reply.frame) < (next.time, next.frame)
    })
}

fn separate_connections(pairs: &[[Packet; 2]]) -> bool {
    sequential(pairs)
        && pairs
            .iter()
            .map(|[req, _]| req.src.port())
            .collect::<HashSet<_>>()
            .len()
            == pairs.len()
}

// Irregular check-ins can have a stable reply size even as the request fields change.
fn hex_checkins(group: &mut [([Packet; 2], usize)], query: bool, bytes: usize) -> Option<Finding> {
    group.sort_unstable_by_key(|([p, _], _)| (p.time, p.frame));
    let mut peers = HashSet::new();
    let mut evidence = Vec::new();
    for w in group.windows(HEX_EXCHANGES) {
        let pairs: [_; HEX_EXCHANGES] = std::array::from_fn(|i| w[i].0);
        let span = pairs[HEX_EXCHANGES - 1][1].time - pairs[0][0].time;
        if span < Duration::from_secs(BURST_SECS)
            || span > Duration::from_secs(CORRELATION_SECS)
            || !separate_connections(&pairs)
        {
            continue;
        }
        // A rotation across five directly addressed servers also distinguishes fixed-size fields.
        let rotating = pairs
            .iter()
            .map(|[req, _]| req.dst.ip())
            .collect::<HashSet<_>>()
            .len()
            == HEX_EXCHANGES;
        if !rotating && w.iter().all(|(_, digits)| *digits == w[0].1) {
            continue;
        }
        let first = evidence.is_empty();
        for pair in pairs {
            if peers.insert(pair[0].dst.ip()) || first {
                evidence.extend(pair);
            }
        }
    }
    (!evidence.is_empty()).then(|| {
        Finding::new(
            Rule::HexCheckins {
                query,
                bytes,
                peers: peers.len(),
            },
            evidence,
        )
    })
}

// Some clients reuse a connection for a short exchange and never establish a cadence.
fn staged_replies(requests: &[&Activity], replies: &HashMap<u64, &Activity>) -> Option<Finding> {
    let Message::Request { host, name, .. } = &requests.first()?.message else {
        return None;
    };
    let peer = requests[0].packet.dst;
    if name.is_empty()
        || !(host.parse::<IpAddr>() == Ok(peer.ip()) || host.parse::<SocketAddr>() == Ok(peer))
    {
        return None;
    }
    requests.array_windows::<3>().find_map(|window| {
        let mut sizes = [0; 3];
        let mut binary = false;
        let mut pairs = [[window[0].packet; 2]; 3];
        for (i, req) in window.iter().enumerate() {
            if !matches!(req.message, Message::Request { form: true, .. }) {
                return None;
            }
            let res = replies.get(&req.packet.frame)?;
            let Message::Response {
                status: 200,
                mime,
                size: Some(n @ 1..),
                opaque_download,
                ..
            } = &res.message
            else {
                return None;
            };
            if !mime.eq_ignore_ascii_case("application/octet-stream") {
                return None;
            }
            pairs[i] = [req.packet, res.packet];
            sizes[i] = *n;
            binary |= opaque_download;
        }
        let [a, b, c] = sizes;
        (binary
            && a < b
            && b <= 2048
            && c >= 4096
            && c >= 4 * b
            && sequential(&pairs)
            && pairs[2][1].time - pairs[0][0].time <= Duration::from_secs(ROTATION_SECS))
        .then(|| Finding::new(Rule::StagedReplies { sizes }, pairs.into_iter().flatten()))
    })
}

fn binary_html_finding(pairs: &[[Packet; 2]]) -> Option<Finding> {
    // Count a rapid pair as one round so the short gap does not hide a longer period.
    for width in [2, 1] {
        for window in pairs.windows(SHORT_RUN * width) {
            if !separate_connections(window) {
                continue;
            }
            let starts: [Packet; SHORT_RUN] = std::array::from_fn(|i| window[i * width][0]);
            if width == 2
                && window
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .any(|w| w[1][0].time - w[0][0].time > TURNAROUND)
            {
                continue;
            }
            if let Some((mean, cv)) = cadence(&starts, |p| p.time)
                && mean >= MIN_POST_PERIOD
                && (width == 2 || cv <= SHORT_CV)
            {
                return Some(Finding::new(
                    Rule::BinaryHtmlPolling {
                        mean,
                        cv,
                        paired: width == 2,
                    },
                    window.iter().flatten().copied(),
                ));
            }
        }
    }
    let window = pairs.windows(POSTS).find(|w| {
        separate_connections(w)
            && w[POSTS - 1][1].time - w[0][0].time <= Duration::from_secs(POST_SECS)
    })?;
    Some(Finding::new(
        Rule::BinaryHtml,
        window.iter().flatten().copied(),
    ))
}

// Named services need stable sizes in both directions or a clear change after failures.
fn retry_polling(attempts: &[([Packet; 2], u64)], status: u16) -> Option<Finding> {
    for &[(a, old), (b, next), (c, size), (d, middle), (e, last)] in attempts.array_windows() {
        let all = [a, b, c, d, e];
        if [old, next, middle, last].iter().all(|&n| n == size)
            && separate_connections(&all)
            && all.iter().all(|[req, res]| {
                res.payload_len == a[1].payload_len && res.time - req.time <= TURNAROUND
            })
            && let Some((mean, cv)) = cadence(&all, |pair| pair[0].time)
            && mean >= MIN_POST_PERIOD
            && cv <= SHORT_CV
        {
            return Some(Finding::new(
                Rule::RejectedPolling { status, mean, cv },
                all.into_iter().flatten(),
            ));
        }
        let tail = [c, d, e];
        if old == next
            && old != size
            && size == middle
            && size == last
            && sequential(&[a, b, c])
            && separate_connections(&tail)
            && e[1].time - a[0].time <= Duration::from_secs(CORRELATION_SECS)
            && tail.iter().all(|[req, res]| {
                req.payload_len == c[0].payload_len && res.payload_len == c[1].payload_len
            })
            && let Some((mean, cv)) = cadence(&tail, |pair| pair[0].time)
            && mean >= MIN_POST_PERIOD
            && cv <= SHORT_CV
        {
            return Some(Finding::new(
                Rule::RetryPolling { status, mean, cv },
                all.into_iter().flatten(),
            ));
        }
    }
    None
}

fn review_posts(exchanges: Vec<(&Activity, &Activity)>, hits: &mut Vec<Finding>) {
    let mut accepted = HashMap::<_, Vec<[Packet; 2]>>::new();
    let mut binary_replies = HashMap::<_, Vec<[Packet; 2]>>::new();
    let mut post_results = HashMap::<_, Vec<[Packet; 2]>>::new();
    let mut binary_hosts = HashMap::<_, Vec<([Packet; 2], u64)>>::new();
    let mut rejected = HashMap::<_, Vec<[Packet; 2]>>::new();
    let mut direct = HashMap::<_, Vec<([Packet; 2], u64)>>::new();
    let mut retries = HashMap::<_, Vec<([Packet; 2], u64)>>::new();
    let mut remote_sessions = HashMap::new();
    let mut reported_sessions = HashSet::new();
    let mut reported_forms = HashSet::new();
    for (request, reply) in exchanges {
        let Message::Request {
            host,
            name: requested,
            size: posted,
            binary,
            netsupport,
            malformed_form,
            ..
        } = &request.message
        else {
            continue;
        };
        let Message::Response {
            status,
            mime,
            size,
            binary_html,
            ..
        } = &reply.message
        else {
            continue;
        };
        let p = reply.packet;
        let client = p.dst.ip();
        let pair = [request.packet, p];
        let numeric = numeric_host(host);
        if let Some(n @ 1..) = *posted
            && matches!(status, 200 | 500..=599)
            && (host.parse::<IpAddr>() == Ok(p.src.ip()) || host.parse::<SocketAddr>() == Ok(p.src))
            && p.time - request.packet.time <= TURNAROUND
        {
            direct
                .entry((client, p.src, requested, *status))
                .or_default()
                .push((pair, n));
        }
        if *status == 200 && *binary_html && posted.is_some_and(|n| n > 0) {
            binary_replies
                .entry((client, p.src, host, requested))
                .or_default()
                .push(pair);
        }
        if *malformed_form
            && (host.parse::<IpAddr>() == Ok(p.src.ip()) || host.parse::<SocketAddr>() == Ok(p.src))
            && reported_forms.insert((client, p.src))
        {
            hits.push(Finding::new(Rule::MalformedForm, pair));
        }
        if *netsupport
            && *status == 200
            && size.is_some_and(|n| n > 0)
            && mime.eq_ignore_ascii_case("application/x-www-form-urlencoded")
            && let Some(previous) = remote_sessions.insert((p.dst, p.src, host, requested), pair)
            && p.time - previous[0].time <= Duration::from_secs(SESSION_SECS)
            && sequential(&[previous, pair])
            && reported_sessions.insert((client, p.src))
        {
            hits.push(Finding::new(
                Rule::RemoteAccess,
                previous.into_iter().chain(pair),
            ));
        }
        if let Some(n @ 1..) = *posted
            && (400..500).contains(status)
        {
            if *binary || numeric {
                rejected
                    .entry((client, p.src.port(), host, requested, *status))
                    .or_default()
                    .push(pair);
            }
            retries
                .entry((client, p.src, host, requested, *status))
                .or_default()
                .push((pair, n));
        }
        if !numeric {
            if *binary || (400..500).contains(status) {
                post_results
                    .entry((client, p.src, host, requested, *binary))
                    .or_default()
                    .push(pair);
            }
            if *status < 300
                && let Some(n @ 1..) = *posted
            {
                if *binary {
                    binary_hosts
                        .entry((client, p.src.port(), host, requested))
                        .or_default()
                        .push((pair, n));
                }
                accepted
                    .entry((client, p.src.port(), host, requested, n))
                    .or_default()
                    .push(pair);
            }
        }
    }
    hits.extend(
        binary_replies
            .values()
            .filter_map(|pairs| binary_html_finding(pairs)),
    );
    for ((_, _, _, status), pairs) in direct {
        for window in pairs.windows(SHORT_RUN) {
            let exchanges: [_; SHORT_RUN] = std::array::from_fn(|i| window[i].0);
            if window.iter().any(|(_, size)| *size != window[0].1)
                && exchanges
                    .iter()
                    .all(|[_, r]| r.payload_len == exchanges[0][1].payload_len)
                && separate_connections(&exchanges)
                && let Some((mean, cv)) = cadence(&exchanges, |pair| pair[0].time)
                && mean >= MIN_POST_PERIOD
                && cv <= SHORT_CV
            {
                hits.push(Finding::new(
                    Rule::DirectPolling { status, mean, cv },
                    exchanges.into_iter().flatten(),
                ));
                break;
            }
        }
    }
    let mut periodic = HashSet::new();
    for (key @ (_, _, _, _, status), pairs) in rejected {
        for window in pairs.windows(SHORT_RUN) {
            if separate_connections(window)
                && let Some((mean, cv)) = cadence(window, |pair| pair[0].time)
                && mean >= MIN_POST_PERIOD
                && cv <= SHORT_CV
            {
                hits.push(Finding::new(
                    Rule::RejectedPolling { status, mean, cv },
                    window.iter().flatten().copied(),
                ));
                periodic.insert(key);
                break;
            }
        }
    }
    for ((client, peer, host, path, status), attempts) in retries {
        if !periodic.contains(&(client, peer.port(), host, path, status))
            && let Some(hit) = retry_polling(&attempts, status)
        {
            hits.push(hit);
        }
    }
    for pairs in binary_hosts.values() {
        for &[(first, _), (second, size), (third, last_size)] in pairs.array_windows() {
            let requests = [first, second, third];
            if size == last_size
                && second[0].dst.ip() != third[0].dst.ip()
                && third[1].time - first[0].time <= Duration::from_secs(POST_SECS)
                && separate_connections(&requests)
            {
                hits.push(Finding::new(
                    Rule::BinaryRotation { size },
                    requests.into_iter().flatten(),
                ));
                break;
            }
        }
    }
    for ((_, _, _, _, binary), pairs) in post_results {
        if let Some(window) = pairs.windows(POSTS).find(|w| {
            w[POSTS - 1][1].time - w[0][0].time <= Duration::from_secs(POST_SECS)
                && separate_connections(w)
        }) {
            hits.push(Finding::new(
                Rule::PostSequence { binary },
                window.iter().flatten().copied(),
            ));
        }
    }
    for ((_, _, _, _, size), mut pairs) in accepted {
        review_post_replies(size, &mut pairs, hits);
    }
}

struct CallbackExchange<'a> {
    pair: [Packet; 2],
    name: &'a str,
    query_len: Option<usize>,
    reply_len: usize,
}

// Group by the HTTP host so a change of server address doesn't break the sequence.
fn upload_callback(
    exchanges: &mut [CallbackExchange<'_>],
    programs: &Downloads,
) -> Option<Finding> {
    exchanges.sort_unstable_by_key(|x| (x.pair[0].time, x.pair[0].frame));
    'window: for w in exchanges.windows(CALLBACK_GETS + 1) {
        let first = &w[0];
        let Some(upload) = w.iter().position(|x| x.query_len.is_none()) else {
            continue;
        };
        if !(2..CALLBACK_GETS).contains(&upload) || w[upload].name == first.name {
            continue;
        }
        let Some([get, download]) = preceding_download(programs, first.pair[0]) else {
            continue;
        };
        let mut ports = HashSet::new();
        let mut servers = HashSet::new();
        let mut lengths = HashSet::new();
        for (i, x) in w.iter().enumerate() {
            if !ports.insert(x.pair[0].src.port()) {
                continue 'window;
            }
            if let Some(len) = x.query_len {
                if x.name != first.name || x.reply_len != first.reply_len {
                    continue 'window;
                }
                servers.insert(x.pair[0].dst.ip());
                lengths.insert(len);
            } else if i != upload {
                continue 'window;
            }
        }
        if servers.len() < 2
            || lengths.len() < 3
            || servers.contains(&download.src.ip())
            || !servers.contains(&w[upload].pair[0].dst.ip())
        {
            continue;
        }
        let mut evidence: Vec<_> = w.iter().flat_map(|x| x.pair).collect();
        evidence.sort_unstable_by_key(|p| (p.time, p.frame));
        let end = evidence.last()?.time;
        if end - download.time <= Duration::from_secs(CHAIN_SECS)
            && end - first.pair[0].time <= Duration::from_secs(BURST_SECS)
        {
            return Some(Finding::new(
                Rule::UploadCallback {
                    peers: servers.len(),
                    bytes: first.reply_len,
                },
                [get, download].into_iter().chain(evidence),
            ));
        }
    }
    None
}

struct PeExchange<'a> {
    name: &'a str,
    get: Packet,
    header: Option<Packet>,
    pe: Packet,
}

// A client can poll for different files over a single persistent connection.
fn pe_polling(group: &[PeExchange<'_>]) -> Option<Finding> {
    group.windows(STARTS).find_map(|window| {
        if window.windows(2).any(|w| w[0].pe.time >= w[1].get.time) {
            return None;
        }
        let (mean, cv) = cadence(window, |x| x.get.time)?;
        let names: HashSet<_> = window.iter().map(|x| x.name).collect();
        (names.len() == STARTS).then(|| {
            Finding::new(
                Rule::PePolling { mean, cv },
                window
                    .iter()
                    .flat_map(|x| [Some(x.get), x.header, Some(x.pe)].into_iter().flatten()),
            )
        })
    })
}

fn review_web(activity: &[&Activity], hits: &mut Vec<Finding>) -> Downloads {
    let mut downloads = Downloads::new();
    let mut pe_requests = HashMap::<_, Vec<_>>::new();
    let mut programs = Downloads::new();
    let mut callback_exchanges = HashMap::<_, Vec<_>>::new();
    let mut pending = HashMap::<_, VecDeque<&Activity>>::new();
    let mut attachments = HashMap::new();
    let mut scripts = HashMap::<_, [Packet; 2]>::new();
    let mut reported_scripts = HashSet::new();
    let mut archives = HashMap::new();
    let mut program_zips = HashMap::<_, [Packet; 2]>::new();
    let mut posts = HashMap::<_, Vec<Packet>>::new();
    let mut polling = HashMap::<_, Vec<&Activity>>::new();
    let mut post_exchanges = Vec::new();
    let mut hex_exchanges = HashMap::<_, Vec<_>>::new();
    let mut replies = HashMap::new();
    let mut queries = HashMap::<_, Vec<(&str, Packet)>>::new();
    let mut opaque = HashMap::<_, (&str, [Packet; 2], Option<Packet>)>::new();
    let mut flash = HashMap::new();
    let mut binary_gets = HashMap::<_, Vec<[Packet; 2]>>::new();
    let mut lookups = HashMap::<_, [Packet; 2]>::new();
    let mut after_lookup = HashMap::new();
    let mut callbacks = HashMap::new();
    let mut binary_starts = HashMap::new();
    let mut post_downloads = HashMap::new();
    let mut key_replies = HashMap::new();
    let mut linked_posts = HashMap::new();
    let mut large_replies = HashMap::new();
    let mut form_headers = HashMap::new();
    let mut redirects = HashMap::new();
    let split: HashSet<_> = activity
        .iter()
        .filter_map(|a| match a.message {
            Message::FilePrefix { header, .. }
            | Message::WarningText { header }
            | Message::FontPrompt { header }
            | Message::BinaryPrefix { header } => Some(header),
            _ => None,
        })
        .collect();
    let mut headers = HashMap::new();
    for event in activity {
        let p = event.packet;
        // Apply a split signature at its own timestamp, after any intervening events.
        if split.contains(&p.frame) {
            headers.insert(p.frame, *event);
            continue;
        }
        let warning_text = matches!(event.message, Message::WarningText { .. });
        let font_text = matches!(event.message, Message::FontPrompt { .. });
        let binary_prefix = matches!(event.message, Message::BinaryPrefix { .. });
        let (event, prefix) = match event.message {
            Message::WarningText { header }
            | Message::FontPrompt { header }
            | Message::BinaryPrefix { header } => {
                let Some(response) = headers.remove(&header) else {
                    continue;
                };
                (response, None)
            }
            Message::FilePrefix { header, kind } => {
                let Some(response) = headers.remove(&header) else {
                    continue;
                };
                (response, Some(kind))
            }
            _ => (*event, None),
        };
        let unnamed_tls = matches!(event.message, Message::TlsNoSni);
        let post = matches!(&event.message, Message::Request { method, .. } if method == "POST");
        if (post || unnamed_tls)
            && let Some(&[get, response]) = lookups.get(&p.src.ip())
            && p.dst.ip() != get.dst.ip()
            && p.time - response.time <= Duration::from_secs(LOOKUP_SECS)
        {
            if post {
                after_lookup.insert(p.frame, [get, response, p]);
            } else {
                hits.push(Finding::new(
                    Rule::IpLookupThenContact { tls: true },
                    [get, response, p],
                ));
            }
            lookups.remove(&p.src.ip());
        }
        match &event.message {
            Message::ContactFormBody { header } => {
                if let Some(post) = form_headers.remove(header) {
                    hits.push(Finding::new(Rule::ContactForm, [post, p]));
                }
            }
            Message::Request {
                method,
                host,
                name,
                query_without_agent,
                form,
                contact_form,
                device_profile,
                ..
            } => {
                pending.entry((p.src, p.dst)).or_default().push_back(event);
                if *device_profile {
                    hits.push(Finding::new(Rule::DeviceProfile, [p]));
                }
                if *contact_form {
                    hits.push(Finding::new(Rule::ContactForm, [p]));
                } else if *form {
                    form_headers.insert(p.frame, p);
                }
                if name == REDACTED || host == REDACTED {
                    continue;
                }
                if let Some(len) = query_without_agent
                    && !host.is_empty()
                    && !numeric_host(host)
                {
                    queries
                        .entry((p.src.ip(), p.dst.port(), name, len))
                        .or_default()
                        .push((host, p));
                }
                polling
                    .entry((p.src.ip(), p.dst, method, host, name))
                    .or_default()
                    .push(event);
                if method == "POST" && numeric_host(host) {
                    posts.entry((p.src.ip(), name)).or_default().push(p);
                }
            }
            Message::Response {
                status,
                name,
                attachment,
                mime,
                size,
                pe,
                pe_encoding,
                zipped_script,
                zipped_program,
                ip_only,
                binary_html,
                fake_warning,
                font_prompt,
                public_key_envelope,
                archive_mismatch,
                missing_zip_header,
                flash_version,
                opaque_download,
                created,
                small_html,
                https_redirect,
                page_redirect,
                ..
            } if *status >= 200 => {
                let Some(queue) = pending.get_mut(&(p.dst, p.src)) else {
                    continue;
                };
                while queue.front().is_some_and(|req| {
                    event.packet.time.saturating_sub(req.packet.time) > Duration::from_secs(120)
                }) {
                    queue.pop_front();
                }
                if queue.front().is_some_and(|r| {
                    (r.packet.time, r.packet.frame) > (event.packet.time, event.packet.frame)
                }) {
                    continue;
                }
                let Some(request) = queue.pop_front() else {
                    continue;
                };
                let Message::Request {
                    method,
                    host,
                    name: requested,
                    size: posted,
                    host_only,
                    binary,
                    untyped_binary,
                    referred_script,
                    hex_field,
                    multipart,
                    query_len,
                    ..
                } = &request.message
                else {
                    continue;
                };
                let client = p.dst.ip();
                let pair = [request.packet, p];
                let opaque_download = *opaque_download || binary_prefix;
                let direct = host.parse::<IpAddr>() == Ok(p.src.ip())
                    || host.parse::<SocketAddr>() == Ok(p.src);
                if let Some(bytes) = small_html
                    && (query_len.is_some() || *multipart)
                    && programs.contains_key(&client)
                    && !host.is_empty()
                    && host != REDACTED
                    && !numeric_host(host)
                    && !requested.is_empty()
                    && requested != REDACTED
                    && p.time - request.packet.time <= Duration::from_secs(SESSION_SECS)
                {
                    callback_exchanges
                        .entry((client, host, p.src.port()))
                        .or_default()
                        .push(CallbackExchange {
                            pair,
                            name: requested,
                            query_len: *query_len,
                            reply_len: *bytes,
                        });
                }
                if let (Some(field), Some(bytes)) = (hex_field, small_html)
                    && matches!(method.as_str(), "GET" | "POST")
                    && !host.is_empty()
                    && host != REDACTED
                    && requested != REDACTED
                    && p.time - request.packet.time <= Duration::from_secs(SESSION_SECS)
                {
                    // Only combine different servers when each request directly names its peer IP.
                    let site = (!direct).then_some((host, p.src.ip()));
                    let (query, digits) = match field {
                        HexField::Query(n) => (true, *n),
                        HexField::FormKey(n) => (false, *n),
                    };
                    let key = (client, p.src.port(), site, method, requested, query, *bytes);
                    hex_exchanges.entry(key).or_default().push((pair, digits));
                }
                if method == "POST" && !host.is_empty() && host != REDACTED && requested != REDACTED
                {
                    post_exchanges.push((request, event));
                    replies.insert(request.packet.frame, event);
                    let endpoint = (client, host, p.src.port(), requested);
                    if *status == 200 && *binary && *binary_html {
                        binary_starts.insert(endpoint, pair);
                    } else if *posted == Some(0)
                        && opaque_download
                        && size.is_some_and(|n| n >= UNTYPED_BYTES)
                    {
                        post_downloads
                            .insert(client, (host, pair, binary_prefix.then_some(event.packet)));
                    } else if *binary
                        && *status == 200
                        && *size == Some(0)
                        && let Some(&initial) = binary_starts.get(&endpoint)
                        && let Some(&(site, transfer, header)) = post_downloads.get(&client)
                        && site != host
                        && transfer[0].dst.ip() != initial[0].dst.ip()
                        && transfer[0].dst.ip() != p.src.ip()
                        && separate_connections(&[initial, transfer, pair])
                        && p.time - initial[0].time <= Duration::from_secs(CHAIN_SECS)
                    {
                        hits.push(Finding::new(
                            Rule::BinaryCallback,
                            initial
                                .into_iter()
                                .chain([transfer[0]])
                                .chain(header)
                                .chain([transfer[1]])
                                .chain(pair),
                        ));
                        binary_starts.remove(&endpoint);
                    }
                    if *status == 200
                        && posted.is_some_and(|n| n > 0)
                        && !requested.is_empty()
                        && mime.eq_ignore_ascii_case("text/html")
                    {
                        let service = (client, p.src, host, requested);
                        if !binary && after_lookup.contains_key(&request.packet.frame) {
                            callbacks.insert(service, pair);
                        } else if *binary
                            && let Some(&initial) = callbacks.get(&service)
                            && let Some(&(site, transfer, header)) = opaque.get(&client)
                            && site != host
                            && transfer[0].dst.ip() != p.src.ip()
                            && initial[0].src != request.packet.src
                            && sequential(&[initial, transfer, pair])
                            && p.time - initial[0].time <= Duration::from_secs(CHAIN_SECS)
                            && let Some(&[get, ip, _]) = after_lookup.get(&initial[0].frame)
                            && ip.src.ip() != transfer[0].dst.ip()
                        {
                            after_lookup.remove(&initial[0].frame);
                            hits.push(Finding::new(
                                Rule::DownloadCallback,
                                [get, ip, initial[0], initial[1], transfer[0]]
                                    .into_iter()
                                    .chain(header)
                                    .chain([transfer[1]])
                                    .chain(pair),
                            ));
                        }
                    }
                }
                let direct_post = method == "POST" && posted.is_some_and(|n| n > 0) && direct;
                let cross_site_get = |target: &str| {
                    method == "GET"
                        && !host.is_empty()
                        && host != REDACTED
                        && host
                            .split(':')
                            .next()
                            .unwrap_or_default()
                            .trim_end_matches('.')
                            != target
                };
                if page_redirect
                    .as_ref()
                    .is_some_and(|(target, _)| cross_site_get(target))
                    || https_redirect.as_ref().is_some_and(|target| {
                        (direct_post && p.src.port() == 80 && requested != REDACTED)
                            || (cross_site_get(&target.host)
                                && (target.extension.is_some()
                                    || numbered_pdf(requested)
                                    || account_redirect(&target.host, host)))
                    })
                {
                    redirects.insert(p.frame, request);
                }
                if direct_post {
                    if *status == 200 && !requested.is_empty() && requested != REDACTED {
                        let service = (client, p.src, requested);
                        if *public_key_envelope {
                            key_replies.insert(service, pair);
                        } else if let Some(&first) = key_replies.get(&service)
                            && separate_connections(&[first, pair])
                            && p.time - first[1].time <= Duration::from_secs(CHAIN_SECS)
                        {
                            hits.push(Finding::new(Rule::KeyReply, first.into_iter().chain(pair)));
                            key_replies.remove(&service);
                        }
                    }
                    if let Some([get, pe]) = preceding_download(&downloads, request.packet)
                        && pe.src.ip() != p.src.ip()
                    {
                        let age = p.time - pe.time;
                        if age <= Duration::from_secs(CHAIN_SECS) {
                            linked_posts.entry(pe.frame).or_insert_with(|| {
                                hits.push(Finding::new(
                                    Rule::PeThenPost,
                                    [get, pe, request.packet, p],
                                ));
                                hits.len() - 1
                            });
                        }
                        if age <= Duration::from_secs(CALLBACK_SECS)
                            && *untyped_binary
                            && *binary_html
                            && requested != REDACTED
                            && posted.is_some_and(|n| n <= 4096)
                            && size.is_some_and(|n| n >= LARGE_TEXT)
                        {
                            let first = large_replies
                                .entry((pe.frame, requested, status))
                                .or_insert(Some(pair));
                            if let Some(previous) = *first
                                && separate_connections(&[previous, pair])
                            {
                                let hit = Finding::new(
                                    Rule::PeBinaryPosts { status: *status },
                                    [get, pe].into_iter().chain(previous).chain(pair),
                                );
                                if let Some(&index) = linked_posts.get(&pe.frame)
                                    && hits[index].evidence()[2].packet.frame == previous[0].frame
                                {
                                    hits[index] = hit;
                                } else {
                                    hits.push(hit);
                                }
                                *first = None;
                            }
                        }
                    }
                    if let Some(&[get, zip]) = program_zips.get(&client)
                        && zip.src.ip() != p.src.ip()
                        && (zip.time, zip.frame) < (request.packet.time, request.packet.frame)
                        && p.time - zip.time <= Duration::from_secs(CHAIN_SECS)
                    {
                        hits.push(Finding::new(
                            Rule::ZipThenPost,
                            [get, zip, request.packet, p],
                        ));
                        program_zips.remove(&client);
                    }
                }
                if *status >= 300
                    || matches!(*status, 204 | 205)
                    || *size == Some(0)
                    || method == "HEAD"
                {
                    continue;
                }
                if *ip_only && method == "GET" && *status == 200 {
                    lookups.insert(client, pair);
                }
                if method == "GET" && !host.is_empty() && host != REDACTED {
                    if *referred_script
                        && *status == 200
                        && direct
                        && (mime.eq_ignore_ascii_case("application/javascript")
                            || mime.eq_ignore_ascii_case("text/javascript"))
                        && size.is_some_and(|n| n > 0)
                        && reported_scripts.insert((client, p.src, requested))
                    {
                        hits.push(Finding::new(
                            Rule::DirectScript,
                            [request.packet, event.packet],
                        ));
                    }
                    if *fake_warning || warning_text || *font_prompt || font_text {
                        hits.push(Finding::new(
                            if *font_prompt || font_text {
                                Rule::FontPrompt
                            } else {
                                Rule::FakeWarning
                            },
                            [request.packet, event.packet]
                                .into_iter()
                                .chain((warning_text || font_text).then_some(p)),
                        ));
                    }
                    if let Some(version) = flash_version
                        && *status == 200
                    {
                        let key = (client, p.src, host);
                        let previous = flash.entry(key).or_insert(Some((*version, pair)));
                        if let Some((old, [get, response])) = *previous {
                            if old != *version
                                && get.src.port() != request.packet.src.port()
                                && p.time - response.time <= TURNAROUND
                                && request.packet.time.abs_diff(get.time) <= TURNAROUND
                            {
                                let mut evidence = [get, response, request.packet, p];
                                evidence.sort_unstable_by_key(|p| (p.time, p.frame));
                                hits.push(Finding::new(Rule::FlashPair, evidence));
                                *previous = None;
                            } else {
                                *previous = Some((*version, pair));
                            }
                        }
                    }
                    if opaque_download {
                        opaque.insert(client, (host, pair, binary_prefix.then_some(event.packet)));
                    } else if (*created
                        || (*status == 200 && mime.eq_ignore_ascii_case("text/html")))
                        && *host_only
                        && let Some(&(earlier, [get, download], header)) = opaque.get(&client)
                        && earlier != host
                        && download.src.ip() != p.src.ip()
                        && (download.time, download.frame)
                            < (request.packet.time, request.packet.frame)
                        && p.time - download.time <= Duration::from_secs(CHAIN_SECS)
                    {
                        hits.push(Finding::new(
                            Rule::ContactAfterDownload { status: *status },
                            [get]
                                .into_iter()
                                .chain(header)
                                .chain([download, request.packet, p]),
                        ));
                        opaque.remove(&client);
                    }
                }
                let file = if name.is_empty() { requested } else { name };
                let pe =
                    *pe || matches!(prefix, Some(FileKind::WindowsPe | FileKind::ImageMismatch));
                if method == "GET" && *status == 200 {
                    if *binary_html
                        && !host.is_empty()
                        && host != REDACTED
                        && !requested.is_empty()
                        && requested != REDACTED
                    {
                        binary_gets
                            .entry((client, p.src, host, requested))
                            .or_default()
                            .push(pair);
                    }
                    let lower = file.to_ascii_lowercase();
                    if *zipped_program || prefix == Some(FileKind::ZippedProgram) {
                        program_zips.insert(client, pair);
                    }
                    let service = (client, p.src, host);
                    if pe {
                        if direct && !requested.is_empty() && requested != REDACTED {
                            pe_requests.entry(service).or_default().push(PeExchange {
                                name: requested,
                                get: request.packet,
                                header: prefix.is_some().then_some(event.packet),
                                pe: p,
                            });
                        }
                        if let Some([get, script]) = scripts.remove(&service)
                            && (script.time, script.frame)
                                < (request.packet.time, request.packet.frame)
                            && p.time - script.time <= Duration::from_secs(CHAIN_SECS)
                        {
                            hits.push(Finding::new(
                                Rule::ScriptThenPe,
                                [get, script, request.packet, p],
                            ));
                        }
                    } else if !*attachment
                        && !host.is_empty()
                        && host != REDACTED
                        && (mime.is_empty() || mime.eq_ignore_ascii_case("text/plain"))
                        && requested.to_ascii_lowercase().rsplit_once('.').is_some_and(
                            |(_, ext)| matches!(ext, "hta" | "ps1" | "vbs" | "wsf" | "bat" | "cmd"),
                        )
                    {
                        scripts.insert(service, pair);
                    }
                    if (lower.ends_with(".7z")
                        && mime.eq_ignore_ascii_case("application/x-7z-compressed"))
                        || (lower.ends_with(".zip") && mime.eq_ignore_ascii_case("application/zip"))
                    {
                        archives.insert(client, pair);
                    } else if mime.is_empty()
                        && !pe
                        && !file.is_empty()
                        && file != REDACTED
                        && !file.contains('.')
                        && size.is_some_and(|n| n >= UNTYPED_BYTES)
                        && let Some([get, archive]) = archives.get(&client).copied()
                        && archive.src.ip() != p.src.ip()
                        && request.packet.time >= archive.time
                        && p.time - archive.time <= Duration::from_secs(CHAIN_SECS)
                    {
                        hits.push(Finding::new(
                            Rule::ArchiveChain,
                            [get, archive, request.packet, p],
                        ));
                        archives.remove(&client);
                    }
                }
                let kind = if let Some(kind) = prefix {
                    kind
                } else if pe_encoding.is_some() {
                    FileKind::EncodedPe
                } else if *zipped_script {
                    FileKind::ZippedScript
                } else if *zipped_program {
                    FileKind::ZippedProgram
                } else if *archive_mismatch {
                    FileKind::ArchiveMismatch
                } else if method == "GET"
                    && *missing_zip_header
                    && file.to_ascii_lowercase().ends_with(".zip")
                {
                    FileKind::MissingZipHeader
                } else if let Some(kind) =
                    file_kind(file, mime, pe, *attachment && !name.is_empty())
                {
                    kind
                } else if method == "GET"
                    && opaque_download
                    && mime.eq_ignore_ascii_case("text/plain")
                    && size.is_some_and(|n| n >= LARGE_TEXT)
                {
                    FileKind::BinaryText
                } else {
                    continue;
                };
                if pe {
                    downloads.entry(client).or_default().push(pair);
                }
                if method == "GET" && (pe || kind == FileKind::ProgramMime) {
                    programs.entry(client).or_default().push(pair);
                }
                if matches!(
                    kind,
                    FileKind::Script | FileKind::ZippedScript | FileKind::Office
                ) {
                    attachments.insert(client, pair);
                } else if pe
                    && let Some(previous) = attachments.get(&client)
                    && request.packet.time >= previous[1].time
                    && p.time - previous[1].time <= Duration::from_secs(CHAIN_SECS)
                {
                    hits.push(Finding::new(
                        Rule::DownloadChain,
                        previous.iter().copied().chain(pair),
                    ));
                    attachments.remove(&client);
                }
                hits.push(Finding::new(
                    Rule::Download {
                        kind,
                        host: host.clone(),
                        name: file.clone(),
                        size: *size,
                    },
                    [request.packet, event.packet]
                        .into_iter()
                        .chain((prefix.is_some() || binary_prefix).then_some(p)),
                ));
            }
            _ => {}
        }
    }
    hits.extend(pe_requests.values().filter_map(|group| pe_polling(group)));
    for ((_, _, _, _, _, query, bytes), mut group) in hex_exchanges {
        hits.extend(hex_checkins(&mut group, query, bytes));
    }
    for group in callback_exchanges.values_mut() {
        hits.extend(upload_callback(group, &programs));
    }
    review_posts(post_exchanges, hits);
    hits.extend(queries.values().filter_map(|group| http_cycle(group)));
    for pairs in binary_gets.values() {
        if let Some(w) = pairs.windows(SHORT_RUN).find(|w| {
            sequential(w)
                && w[SHORT_RUN - 1][1].time - w[0][0].time <= Duration::from_secs(BURST_SECS)
        }) {
            hits.push(Finding::new(Rule::BinaryGets, w.iter().flatten().copied()));
        }
    }
    if !redirects.is_empty() {
        review_redirects(activity, &redirects, hits);
    }
    for requests in polling.values() {
        hits.extend(staged_replies(requests, &replies));
        hits.extend(
            checkins(requests, &replies).or_else(|| http_polling(requests, &mut after_lookup)),
        );
    }
    let mut contacts = HashSet::new();
    let mut after_lookup: Vec<_> = after_lookup.into_values().collect();
    after_lookup.sort_unstable_by_key(|[_, _, p]| (p.time, p.frame));
    for [check, ip, post] in after_lookup {
        if let Some([get, pe]) = preceding_download(&downloads, check)
            && pe.src.ip() != ip.src.ip()
            && pe.src.ip() != post.dst.ip()
            && let Some(reply) = replies.get(&post.frame)
            && matches!(
                reply.message,
                Message::Response {
                    status: 200,
                    binary_html: true,
                    ..
                }
            )
            && reply.packet.time - post.time <= Duration::from_secs(SESSION_SECS)
            && reply.packet.time - pe.time <= Duration::from_secs(CHAIN_SECS)
        {
            hits.push(Finding::new(
                Rule::PeHttpCallback,
                [get, pe, check, ip, post, reply.packet],
            ));
        } else if contacts.insert((post.src.ip(), post.dst)) {
            hits.push(Finding::new(
                Rule::IpLookupThenContact { tls: false },
                [check, ip, post],
            ));
        }
    }
    for ((_, name), requests) in posts {
        if let Some(window) = requests
            .windows(POSTS)
            .find(|w| w[POSTS - 1].time - w[0].time <= Duration::from_secs(POST_SECS))
        {
            let peers = window
                .iter()
                .map(|p| p.dst.ip())
                .collect::<HashSet<_>>()
                .len();
            hits.push(Finding::new(
                Rule::DirectPost {
                    name: name.clone(),
                    peers,
                },
                window.iter().copied(),
            ));
        }
    }
    downloads
}

fn numbered_pdf(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, ext)| {
        ext.eq_ignore_ascii_case("pdf")
            && stem.len() >= 16
            && stem.bytes().all(|b| b.is_ascii_digit())
    })
}

fn account_redirect(target: &str, host: &str) -> bool {
    let parent = host
        .split(':')
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    let Some(prefix) = target
        .strip_suffix(parent)
        .and_then(|s| s.strip_suffix('.'))
    else {
        return false;
    };
    let labels = prefix.split('.');
    parent.contains('.')
        && labels.clone().count() >= 4
        && labels
            .filter(|label| {
                ["login", "account", "billing", "verify", "confirm", "locked"]
                    .iter()
                    .any(|term| label.contains(term))
            })
            .count()
            >= 2
}

fn review_redirects(
    activity: &[&Activity],
    requests: &HashMap<u64, &Activity>,
    hits: &mut Vec<Finding>,
) {
    let mut pending = HashMap::new();
    let mut pages = HashMap::new();
    let mut upgrades = HashMap::<_, Vec<[Packet; 3]>>::new();
    for event in activity {
        let p = event.packet;
        let contact = match &event.message {
            Message::Response {
                page_redirect: Some((host, tls)),
                ..
            } => {
                if let Some(request) = requests.get(&p.frame) {
                    pages.insert((p.dst.ip(), host.as_str(), *tls), [request.packet, p]);
                }
                continue;
            }
            Message::Request { method, host, .. } if method == "GET" && p.dst.port() == 80 => {
                Some((host.strip_suffix(":80").unwrap_or(host), false))
            }
            Message::Tls(name) if p.dst.port() == 443 => Some((name.as_str(), true)),
            _ => None,
        };
        if let Some((host, tls)) = contact
            && let Some([get, response]) =
                pages.remove(&(p.src.ip(), host.trim_end_matches('.'), tls))
            && p.time - response.time <= Duration::from_secs(SESSION_SECS)
        {
            hits.push(Finding::new(Rule::PageRedirect, [get, response, p]));
        }
        let host = match &event.message {
            Message::Response {
                https_redirect: Some(target),
                ..
            } => {
                let key = (p.dst.ip(), target.host.clone(), target.port);
                if let Some(&request) = requests.get(&p.frame) {
                    pending.insert(key, (request, p, target));
                } else {
                    pending.remove(&key);
                }
                continue;
            }
            Message::Tls(name) if name.parse::<IpAddr>().is_err() => {
                name.trim_end_matches('.').to_owned()
            }
            Message::TlsNoSni => p.dst.ip().to_string(),
            _ => continue,
        };
        let Some((request, response, target)) = pending.remove(&(p.src.ip(), host, p.dst.port()))
        else {
            continue;
        };
        let Message::Request { method, name, .. } = &request.message else {
            continue;
        };
        let delay = p.time - response.time;
        let evidence = [request.packet, response, p];
        if method == "GET" {
            if delay > Duration::from_secs(SESSION_SECS) {
                continue;
            }
            let rule = if let Some(ext) = &target.extension {
                Rule::FileRedirect {
                    extension: ext.clone(),
                }
            } else if numbered_pdf(name) {
                Rule::DocumentRedirect
            } else if response.src.ip() == p.dst.ip() {
                Rule::AccountRedirect
            } else {
                continue;
            };
            hits.push(Finding::new(rule, evidence));
        } else if delay <= TURNAROUND {
            upgrades
                .entry((
                    request.packet.src.ip(),
                    request.packet.dst,
                    name,
                    &target.host,
                    p.dst,
                ))
                .or_default()
                .push(evidence);
        }
    }
    for rounds in upgrades.values() {
        for window in rounds.windows(POSTS) {
            if window.windows(2).all(|w| w[0][2].time < w[1][0].time)
                && [0, 2].into_iter().all(|i| {
                    window
                        .iter()
                        .map(|r| r[i].src.port())
                        .collect::<HashSet<_>>()
                        .len()
                        == POSTS
                })
                && let Some((mean, cv)) = cadence(window, |r| r[0].time)
                && mean >= MIN_POST_PERIOD
                && cv <= SHORT_CV
            {
                hits.push(Finding::new(
                    Rule::RedirectPolling { mean, cv },
                    window.iter().flatten().copied(),
                ));
                break;
            }
        }
    }
}

fn review_tls(
    activity: &[&Activity],
    segments: &[Segment],
    downloads: &Downloads,
    hits: &mut Vec<Finding>,
) -> Option<String> {
    let mut unnamed = HashMap::<_, Vec<Packet>>::new();
    let mut named = HashMap::<_, Vec<Packet>>::new();
    let mut gateways = HashMap::new();
    let mut changing_names = HashMap::<_, Vec<(&str, Packet)>>::new();
    for event in activity {
        let p = event.packet;
        match &event.message {
            Message::TlsNoSni => unnamed.entry(p.src.ip()).or_default().push(p),
            Message::Tls(name) if onion_gateway(name) => {
                let first = gateways.entry((p.src.ip(), name)).or_insert(Some(p));
                if let Some(start) = *first
                    && start.src.port() != p.src.port()
                {
                    hits.push(Finding::new(Rule::OnionGateway, [start, p]));
                    *first = None;
                }
            }
            Message::Tls(name) => {
                named.entry((p.src.ip(), p.dst, name)).or_default().push(p);
                if let Some((stem, suffix)) = name.trim_end_matches('.').rsplit_once('.')
                    && (2..=63).contains(&suffix.len())
                    && suffix.bytes().all(|b| b.is_ascii_lowercase())
                    && let Some(label) = stem.rsplit('.').next()
                    && (12..=32).contains(&label.len())
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
                    && label.bytes().any(|c| c.is_ascii_digit())
                    && label.bytes().any(|c| c.is_ascii_lowercase())
                {
                    let envelope = p.payload_len - name.len();
                    changing_names
                        .entry((p.src.ip(), envelope))
                        .or_default()
                        .push((label, p));
                }
            }
            _ => {}
        }
    }
    for group in changing_names.values() {
        // On standard ports require a larger burst before flagging changing server names.
        if let Some(window) = [TLS_PEERS, STARTS].into_iter().find_map(|count| {
            group.windows(count).find(|w| {
                w[count - 1].1.time - w[0].1.time <= Duration::from_secs(BURST_SECS)
                    && (count == STARTS || w.iter().any(|(_, p)| p.dst.port() > 1023))
                    && w.iter().map(|(name, _)| name).collect::<HashSet<_>>().len() == count
                    && w.iter()
                        .map(|(_, p)| p.dst.ip())
                        .collect::<HashSet<_>>()
                        .len()
                        == count
            })
        }) {
            hits.push(Finding::new(
                Rule::ChangingSni,
                window.iter().map(|(_, p)| *p),
            ));
        }
    }
    let mut records = TlsRecords::new();
    for hello in named.values().filter(|g| g.len() >= TLS_STARTS).flatten() {
        records.entry((hello.src, hello.dst)).or_default();
    }
    for hello in unnamed
        .values()
        .filter(|g| g.len() >= TLS_PEERS)
        .flatten()
        .filter(|p| p.dst.port() > 1023)
    {
        records.entry((hello.src, hello.dst)).or_default();
        records.entry((hello.dst, hello.src)).or_default();
    }
    if !records.is_empty() {
        for p in segments.iter().filter_map(Segment::tls_record) {
            if let Some(flow) = records.get_mut(&(p.src, p.dst)) {
                flow.push(p);
            }
        }
        for group in records.values_mut() {
            group.sort_unstable_by_key(|p| (p.time, p.frame));
        }
    }
    for packets in unnamed.values() {
        review_unnamed_tls(packets, downloads, &records, hits);
    }
    for packets in named.values().filter(|g| g.len() >= TLS_STARTS) {
        hits.extend(tls_rounds(packets, downloads).or_else(|| tls_records(packets, &records)));
    }
    let count = unnamed.values().map(Vec::len).sum::<usize>();
    if count > 0 {
        return Some(format!(
            "{count} TLS ClientHellos without SNI. Check peers and timing."
        ));
    }
    let ((_, _, name), packets) = named
        .iter()
        .max_by_key(|(_, packets)| (packets.len(), std::cmp::Reverse(packets[0].frame)))?;
    Some(format!(
        "Frame #{} · {} TLS ClientHello{} to {name}. TLS content is unavailable.",
        packets[0].frame,
        packets.len(),
        if packets.len() == 1 { "" } else { "s" }
    ))
}

type TlsRecords = HashMap<(SocketAddr, SocketAddr), Vec<Packet>>;

fn next_record(flow: &[Packet], after: Packet) -> Option<Packet> {
    let i = flow.partition_point(|p| (p.time, p.frame) <= (after.time, after.frame));
    flow.get(i).copied()
}

struct TlsSession {
    hello: Packet,
    record: Packet,
}

fn tls_records(hellos: &[Packet], records: &TlsRecords) -> Option<Finding> {
    let mut sessions = Vec::new();
    for &hello in hellos {
        let flow = records.get(&(hello.src, hello.dst))?;
        if let Some(record) = next_record(flow, hello)
            && record.time - hello.time <= Duration::from_secs(5)
        {
            sessions.push(TlsSession { hello, record });
        }
    }
    let evidence = |s: &TlsSession| [s.hello, s.record];
    for window in sessions.windows(TLS_STARTS) {
        if window
            .iter()
            .all(|s| s.record.payload_len == window[0].record.payload_len)
            && let Some((mean, cv)) = cadence(window, |s| s.hello.time)
            && mean >= MIN_TLS_GAP as f64
            && cv <= SHORT_CV
            && window
                .iter()
                .map(|s| s.hello.src.port())
                .collect::<HashSet<_>>()
                .len()
                == TLS_STARTS
        {
            return Some(Finding::new(
                Rule::TlsRecordPolling { mean, cv },
                window.iter().flat_map(evidence),
            ));
        }
    }

    // Bursts may be irregular. Require matching record lengths across three rounds.
    let mut bursts = Vec::new();
    for round in
        sessions.chunk_by(|a, b| b.hello.time - a.hello.time <= Duration::from_secs(ROUND_SECS))
    {
        if let [first, second, ..] = round
            && round.last()?.hello.time - first.hello.time <= Duration::from_secs(MAX_ROUND_SECS)
            && round
                .iter()
                .all(|s| s.record.payload_len == first.record.payload_len)
        {
            bursts.push([first, second]);
        }
    }
    for window in bursts.windows(3) {
        if window.windows(2).all(|w| {
            w[1][0].hello.time - w[0][0].hello.time >= Duration::from_secs(MIN_TLS_GAP)
                && w[1][0].record.payload_len == w[0][0].record.payload_len
        }) && window
            .iter()
            .flatten()
            .map(|s| s.hello.src.port())
            .collect::<HashSet<_>>()
            .len()
            == 6
        {
            let mut packets: Vec<_> = window
                .iter()
                .flatten()
                .copied()
                .flat_map(evidence)
                .collect();
            packets.sort_unstable_by_key(|p| (p.time, p.frame));
            return Some(Finding::new(
                Rule::TlsRecordBursts {
                    bytes: window[0][0].record.payload_len,
                },
                packets,
            ));
        }
    }
    None
}

fn tls_rounds(packets: &[Packet], downloads: &Downloads) -> Option<Finding> {
    // Multiple connections opened together represent a single polling round.
    let rounds: Vec<_> = packets
        .chunk_by(|a, b| b.time - a.time <= Duration::from_secs(ROUND_SECS))
        .filter(|r| {
            r.len() >= 2
                && r[0].src.port() != r[1].src.port()
                && r[r.len() - 1].time - r[0].time <= Duration::from_secs(MAX_ROUND_SECS)
        })
        .collect();
    // Longer bursts can interrupt an otherwise regular series of short rounds.
    let short: Vec<_> = rounds
        .iter()
        .copied()
        .filter(|r| r[r.len() - 1].time - r[0].time <= Duration::from_secs(ROUND_SECS))
        .collect();
    for window in short.windows(TLS_ROUNDS).chain(rounds.windows(TLS_ROUNDS)) {
        if window
            .windows(2)
            .all(|w| w[1][0].time - w[0][0].time >= Duration::from_secs(MIN_TLS_GAP))
            && let Some((mean, cv)) = cadence(window, |r| r[0].time)
        {
            return Some(Finding::new(
                Rule::TlsRounds { mean, cv },
                window.iter().flat_map(|r| [r[0], r[1]]),
            ));
        }
    }
    for window in short.windows(PE_ROUNDS).chain(rounds.windows(PE_ROUNDS)) {
        let first = window[0][0];
        if let Some([get, pe]) = preceding_download(downloads, first)
            && pe.src.ip() != first.dst.ip()
            && window[PE_ROUNDS - 1][1].time - pe.time <= Duration::from_secs(CORRELATION_SECS)
            && let Some((mean, cv)) = cadence(window, |r| r[0].time)
            && mean >= MIN_TLS_GAP as f64
            && cv <= SHORT_CV
        {
            return Some(Finding::new(
                Rule::PeThenRounds { mean, cv },
                [get, pe]
                    .into_iter()
                    .chain(window.iter().flat_map(|r| [r[0], r[1]])),
            ));
        }
    }
    None
}

fn tls_polling(window: &[Packet]) -> Option<Rule> {
    if window
        .iter()
        .map(|p| p.src.port())
        .collect::<HashSet<_>>()
        .len()
        != TLS_STARTS
    {
        return None;
    }
    if let Some((mean, cv)) = cadence(window, |p| p.time) {
        return Some(Rule::TlsPolling { mean, cv });
    }
    // Allow one double interval without inventing a missing connection.
    let mut gaps: [f64; TLS_STARTS - 1] =
        std::array::from_fn(|i| (window[i + 1].time - window[i].time).as_secs_f64());
    gaps.sort_unstable_by(f64::total_cmp);
    let median = gaps[gaps.len() / 2];
    let (&long, regular) = gaps.split_last()?;
    let near = |actual: f64, expected: f64| (actual - expected).abs() <= expected * GAP_TOLERANCE;
    (median >= MIN_TLS_PERIOD
        && near(long, 2.0 * median)
        && regular.iter().all(|&gap| near(gap, median)))
    .then_some(Rule::TlsDoubleGap { median, long })
}

fn cycle_period(window: &[Packet], peers: usize, minimum: f64) -> Option<f64> {
    let first = &window[..peers];
    let period =
        (window[peers * (CYCLES - 1)].time - first[0].time).as_secs_f64() / (CYCLES - 1) as f64;
    (period >= minimum
        && first
            .iter()
            .map(|p| p.dst.ip())
            .collect::<HashSet<_>>()
            .len()
            == peers
        && window.iter().zip(&window[peers..]).all(|(a, b)| {
            a.dst == b.dst
                && a.src.port() != b.src.port()
                && ((b.time - a.time).as_secs_f64() - period).abs() <= period * MAX_CV
        }))
    .then_some(period)
}

fn http_cycle(queries: &[(&str, Packet)]) -> Option<Finding> {
    if queries.len() < HTTP_PEERS * CYCLES {
        return None;
    }
    let packets: Vec<_> = queries.iter().map(|(_, p)| *p).collect();
    for peers in HTTP_PEERS..=16 {
        for (w, hosts) in packets
            .windows(peers * CYCLES)
            .zip(queries.windows(peers * CYCLES))
        {
            if w[0].dst == w[peers].dst
                && let Some(period) = cycle_period(w, peers, MIN_POST_PERIOD)
                && hosts[..peers]
                    .iter()
                    .map(|(h, _)| h)
                    .collect::<HashSet<_>>()
                    .len()
                    == peers
                && hosts.iter().zip(&hosts[peers..]).all(|(a, b)| a.0 == b.0)
            {
                return Some(Finding::new(
                    Rule::HttpCycle { peers, period },
                    w.iter().copied(),
                ));
            }
        }
    }
    None
}

fn tls_cycle(packets: &[Packet]) -> Option<Finding> {
    // A client can visit several services in order before repeating the same round.
    for peers in TLS_PEERS..=6 {
        for window in packets.windows(peers * CYCLES) {
            if window[0].dst == window[peers].dst
                && window[..peers].iter().any(|p| p.dst.port() > 1023)
                && let Some(period) = cycle_period(window, peers, MIN_TLS_GAP as f64)
            {
                return Some(Finding::new(
                    Rule::TlsCycle { peers, period },
                    window.iter().copied(),
                ));
            }
        }
    }
    None
}

// Two intervals alone are weak evidence. Require a prompt exchange on each socket.
fn rotating_tls(hellos: &[Packet], records: &TlsRecords) -> Option<Finding> {
    let high: Vec<_> = hellos
        .iter()
        .copied()
        .filter(|p| p.dst.port() > 1023)
        .collect();
    high.windows(TLS_PEERS).find_map(|w| {
        let (mean, cv) = cadence(w, |p| p.time)?;
        if mean < MIN_TLS_GAP as f64
            || cv > SHORT_CV
            || w.iter().any(|p| p.payload_len != w[0].payload_len)
            || w.iter().map(|p| p.src.port()).collect::<HashSet<_>>().len() != TLS_PEERS
            || w.iter().map(|p| p.dst.ip()).collect::<HashSet<_>>().len() != TLS_PEERS
        {
            return None;
        }
        let mut evidence = Vec::with_capacity(TLS_PEERS * 3);
        for &hello in w {
            let sent = next_record(records.get(&(hello.src, hello.dst))?, hello)?;
            let reply = next_record(records.get(&(hello.dst, hello.src))?, hello)?;
            if sent.time - hello.time > Duration::from_secs(5)
                || (sent.time, sent.frame) >= (reply.time, reply.frame)
                || reply.time - sent.time > TURNAROUND
                || reply.time - w[0].time > Duration::from_secs(TLS_SECS)
            {
                return None;
            }
            evidence.extend([hello, sent, reply]);
        }
        Some(Finding::new(
            Rule::RotatingTlsCheckins { mean, cv },
            evidence,
        ))
    })
}

fn review_unnamed_tls(
    packets: &[Packet],
    downloads: &Downloads,
    records: &TlsRecords,
    hits: &mut Vec<Finding>,
) {
    let cycle = tls_cycle(packets);
    let rotation_hit = if cycle.is_none() {
        rotating_tls(packets, records)
    } else {
        None
    };
    let mut rotation = rotation_hit.is_some();
    hits.extend(cycle);
    hits.extend(rotation_hit);
    let mut services = HashMap::<_, Vec<Packet>>::new();
    let mut recent = VecDeque::<Packet>::new();
    for &p in packets {
        services.entry(p.dst).or_default().push(p);
        if rotation {
            continue;
        }
        recent.retain(|old| {
            old.dst.ip() != p.dst.ip() && p.time - old.time <= Duration::from_secs(TLS_SECS)
        });
        recent.push_back(p);
        if recent.len() > TLS_PEERS {
            recent.pop_front();
        }
        if recent.len() == TLS_PEERS
            && recent.iter().filter(|p| p.dst.port() > 1023).count() >= 2
            && recent
                .iter()
                .zip(recent.iter().skip(1))
                .all(|(a, b)| b.time - a.time >= Duration::from_secs(5))
        {
            hits.push(Finding::new(Rule::TlsRotation, recent.iter().copied()));
            rotation = true;
        }
    }
    for group in services.values() {
        if group[0].dst.port() > 1023
            && let Some(window) = group.windows(TLS_BURST).find(|w| {
                w[TLS_BURST - 1].time - w[0].time <= Duration::from_secs(BURST_SECS)
                    && w.windows(2)
                        .all(|pair| pair[1].time - pair[0].time >= Duration::from_secs(1))
                    && w.iter().map(|p| p.src.port()).collect::<HashSet<_>>().len() == TLS_BURST
            })
        {
            hits.push(Finding::new(Rule::TlsBurst, window.iter().copied()));
        }
        if let Some((rule, window)) = group
            .windows(TLS_STARTS)
            .find_map(|w| tls_polling(w).map(|rule| (rule, w)))
        {
            hits.push(Finding::new(rule, window.iter().copied()));
            continue;
        }
        for window in group.windows(SHORT_RUN) {
            let first = window[0];
            if let Some([get, pe]) = preceding_download(downloads, first)
                && pe.src.ip() != first.dst.ip()
                && window[SHORT_RUN - 1].time - pe.time <= Duration::from_secs(CORRELATION_SECS)
                && window.iter().all(|p| p.payload_len == first.payload_len)
                && window
                    .iter()
                    .map(|p| p.src.port())
                    .collect::<HashSet<_>>()
                    .len()
                    == SHORT_RUN
                && let Some((mean, cv)) = cadence(window, |p| p.time)
                && mean >= MIN_TLS_GAP as f64
                && cv <= SHORT_CV
            {
                hits.push(Finding::new(
                    Rule::PeThenTls { mean, cv },
                    [get, pe].into_iter().chain(window.iter().copied()),
                ));
                break;
            }
        }
    }
}

fn review_dns(activity: &[Activity], hits: &mut Vec<Finding>) {
    let mut clients = HashMap::<_, VecDeque<(&str, Packet)>>::new();
    for event in activity {
        let Message::Dns {
            name, failed: true, ..
        } = &event.message
        else {
            continue;
        };
        let p = event.packet;
        let recent = clients.entry(p.dst.ip()).or_default();
        if recent.len() == FAILURES {
            continue;
        }
        recent.retain(|(n, old)| *n != name && p.time - old.time <= Duration::from_secs(DNS_SECS));
        recent.push_back((name, p));
        if recent.len() == FAILURES {
            hits.push(Finding::new(
                Rule::NameFailures,
                recent.iter().map(|(_, packet)| *packet),
            ));
        }
    }
}

fn review_udp(datagrams: &mut [Packet], downloads: &Downloads, hits: &mut Vec<Finding>) {
    let key = |p: &Packet| (p.src.ip(), p.dst.port());
    datagrams.sort_unstable_by_key(|p| (key(p), p.time, p.frame));
    let window = Duration::from_secs(FANOUT_SECS);
    for group in datagrams.chunk_by(|a, b| key(a) == key(b)) {
        if group.len() < FANOUT_HOSTS {
            continue;
        }
        let mut samples = Vec::new();
        let mut linked = false;
        let (mut hosts, mut bursts, mut packets) = (0, 0, 0);
        for burst in group.chunk_by(|a, b| b.time - a.time <= window) {
            if burst.len() < FANOUT_HOSTS {
                continue;
            }
            let mut latest = HashMap::new();
            let mut left = 0;
            let mut peak = (0, 0, 0);
            for (right, p) in burst.iter().enumerate() {
                while p.time - burst[left].time > window {
                    let ip = burst[left].dst.ip();
                    if latest.get(&ip) == Some(&left) {
                        latest.remove(&ip);
                    }
                    left += 1;
                }
                latest.insert(p.dst.ip(), right);
                if latest.len() > peak.0 {
                    peak = (latest.len(), left, right);
                }
            }
            if peak.0 >= FANOUT_HOSTS {
                hosts = hosts.max(peak.0);
                bursts += 1;
                packets += burst.len();
                let start = burst[peak.1];
                let end = burst[peak.2];
                if !linked
                    && let Some([request, response]) = preceding_download(downloads, start)
                    && start.time - response.time <= Duration::from_secs(CHAIN_SECS)
                {
                    hits.push(Finding::new(
                        Rule::PeThenUdp {
                            hosts: peak.0,
                            port: start.dst.port(),
                            delay: start.time - response.time,
                        },
                        [request, response, start, end],
                    ));
                    linked = true;
                }
                // Use the edges of each peak window so a burst never floods the evidence table.
                if samples.len() < 16 {
                    samples.extend([start, end]);
                }
            }
        }
        if bursts > 0 {
            hits.push(Finding::new(
                Rule::Fanout {
                    hosts,
                    bursts,
                    packets,
                },
                samples,
            ));
        }
    }
}
