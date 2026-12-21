use crate::{Evidence, Finding, Rule, capture::Syn};
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

const RETRY_WINDOW: Duration = Duration::from_secs(60);
pub(crate) const REPLY_WINDOW: Duration = Duration::from_secs(10);
pub(crate) const STARTS: usize = 8;
pub(crate) const MIN_MEAN: f64 = 5.0;
pub(crate) const MAX_CV: f64 = 0.15;
pub(crate) const PORTS: usize = 20;
pub(crate) const SWEEP_WINDOW: Duration = Duration::from_secs(10);
pub(crate) const UNANSWERED: usize = 20;
pub(crate) const TCP_HOSTS: usize = 64;
pub(crate) const TCP_WINDOW: Duration = Duration::from_secs(120);
pub(crate) const SMB_STARTS: usize = 12;
pub(crate) const SMB_PEERS: usize = 4;
pub(crate) const MAX_REPLIES: usize = TCP_HOSTS / 10;
pub(crate) const MAIL_HOSTS: usize = 32;
pub(crate) const MAIL_WINDOW: Duration = Duration::from_secs(60);
pub(crate) const RETRY_GAP: std::ops::RangeInclusive<Duration> =
    Duration::from_secs(2)..=Duration::from_secs(90);

pub(crate) fn attempts(mut events: Vec<Syn>) -> Vec<Evidence> {
    events.sort_unstable_by_key(|event| (event.packet.time, event.packet.frame));
    let mut starts = Vec::<Evidence>::new();
    let mut latest = HashMap::<_, usize>::new();
    for event in events {
        let syn = event.packet;
        if let Some(ack) = event.acknowledgment {
            // TCP acknowledges the SYN itself, including at the sequence wrap boundary.
            let key = (syn.dst, syn.src, ack.wrapping_sub(1));
            if let Some(&index) = latest.get(&key) {
                let start: &mut Evidence = &mut starts[index];
                if syn.time - start.packet.time <= REPLY_WINDOW {
                    start.reply.get_or_insert(syn.frame);
                }
            }
        } else {
            let key = (syn.src, syn.dst, syn.tcp_sequence);
            if let Some(&index) = latest.get(&key)
                && syn.time - starts[index].packet.time <= RETRY_WINDOW
            {
                continue;
            }
            latest.insert(key, starts.len());
            starts.push(Evidence {
                packet: syn,
                reply: None,
            });
        }
    }
    starts
}

pub(crate) fn findings(mut starts: Vec<Evidence>) -> Vec<Finding> {
    let mut hits = service_patterns(&starts);
    mail_fanout(&starts, &mut hits);
    // Group by peers without losing chronological order within each pair.
    starts.sort_by_key(|a| (a.packet.src.ip(), a.packet.dst.ip()));
    for pair in starts.chunk_by(|a, b| {
        a.packet.src.ip() == b.packet.src.ip() && a.packet.dst.ip() == b.packet.dst.ip()
    }) {
        if pair.len() >= PORTS
            && let Some(hit) = port_sweep(pair)
        {
            hits.push(hit);
        }
        if pair.len() < STARTS {
            continue;
        }
        let mut services = HashMap::<u16, Vec<Evidence>>::new();
        for &a in pair.iter().filter(|a| a.reply.is_some()) {
            services.entry(a.packet.dst.port()).or_default().push(a);
        }
        hits.extend(
            services
                .values()
                .filter_map(|group| periodic_attempts(group)),
        );
    }
    hits
}

fn mail_fanout(starts: &[Evidence], hits: &mut Vec<Finding>) {
    let mut clients = HashMap::<_, Vec<Evidence>>::new();
    for &start in starts {
        let p = start.packet;
        if !matches!(p.dst.port(), 465 | 587) {
            continue;
        }
        let recent = clients.entry(p.src.ip()).or_default();
        if recent.len() == MAIL_HOSTS {
            continue;
        }
        recent.retain(|old| {
            old.packet.dst.ip() != p.dst.ip() && p.time - old.packet.time <= MAIL_WINDOW
        });
        recent.push(start);
        if recent.len() == MAIL_HOSTS {
            hits.push(Finding {
                rule: Rule::MailFanout,
                evidence: recent.clone(),
            });
        }
    }
}

fn service_patterns(starts: &[Evidence]) -> Vec<Finding> {
    let mut services = HashMap::<_, Vec<&Evidence>>::new();
    for start in starts {
        let p = start.packet;
        services
            .entry((p.src.ip(), p.dst.port()))
            .or_default()
            .push(start);
    }
    let mut hits = Vec::new();
    for ((_, port), group) in services {
        if port == 445 {
            let answered: Vec<_> = group
                .iter()
                .copied()
                .filter(|a| a.reply.is_some())
                .collect();
            if let Some(window) = answered.windows(SMB_STARTS).find(|w| {
                if w[SMB_STARTS - 1].packet.time - w[0].packet.time > SWEEP_WINDOW {
                    return false;
                }
                let mut peers = HashMap::new();
                for a in *w {
                    *peers.entry(a.packet.dst.ip()).or_insert(0) += 1;
                }
                peers.values().filter(|&&count| count >= 2).count() >= SMB_PEERS
                    && w.iter()
                        .map(|a| a.packet.src.port())
                        .collect::<HashSet<_>>()
                        .len()
                        == SMB_STARTS
            }) {
                hits.push(Finding {
                    rule: Rule::SmbBurst,
                    evidence: window.iter().map(|&&a| a).collect(),
                });
            }
        }
        if let Some(window) = group.windows(TCP_HOSTS).find(|w| {
            w[TCP_HOSTS - 1].packet.time - w[0].packet.time <= TCP_WINDOW
                && w.iter().filter(|a| a.reply.is_some()).count() <= MAX_REPLIES
                && w.iter()
                    .map(|a| a.packet.dst.ip())
                    .collect::<HashSet<_>>()
                    .len()
                    == TCP_HOSTS
        }) {
            hits.push(Finding {
                rule: Rule::TcpFanout,
                evidence: window.iter().map(|&&a| a).collect(),
            });
        }
        let Some(window) = group.windows(UNANSWERED).find(|w| {
            w.iter().all(|a| a.reply.is_none())
                && w.windows(2)
                    .all(|pair| RETRY_GAP.contains(&(pair[1].packet.time - pair[0].packet.time)))
                && w.iter()
                    .map(|a| a.packet.src.port())
                    .collect::<HashSet<_>>()
                    .len()
                    == UNANSWERED
        }) else {
            continue;
        };
        let peers = window
            .iter()
            .map(|a| a.packet.dst.ip())
            .collect::<HashSet<_>>()
            .len();
        hits.push(Finding::new(
            Rule::Unanswered { peers },
            window.iter().map(|a| a.packet),
        ));
    }
    hits
}

fn periodic_attempts(group: &[Evidence]) -> Option<Finding> {
    for window in group.windows(STARTS) {
        if let Some((mean, cv)) = cadence(window, |event| event.packet.time) {
            return Some(Finding {
                rule: Rule::Beacon { mean, cv },
                evidence: window.to_vec(),
            });
        }
    }
    None
}

pub(crate) fn cadence<T>(window: &[T], time: impl Fn(&T) -> Duration) -> Option<(f64, f64)> {
    gap_stats(window, time).filter(|&(_, cv)| cv <= MAX_CV)
}

pub(crate) fn gap_stats<T>(window: &[T], time: impl Fn(&T) -> Duration) -> Option<(f64, f64)> {
    if window.len() < 2 {
        return None;
    }
    let gaps = window
        .windows(2)
        .map(|p| (time(&p[1]) - time(&p[0])).as_secs_f64());
    let n = (window.len() - 1) as f64;
    let mean = gaps.clone().sum::<f64>() / n;
    if mean < MIN_MEAN {
        return None;
    }
    let variance = gaps.map(|gap| (gap - mean).powi(2)).sum::<f64>() / n;
    let cv = variance.sqrt() / mean;
    Some((mean, cv))
}

fn port_sweep(pair: &[Evidence]) -> Option<Finding> {
    let mut counts = HashMap::<u16, usize>::new();
    let mut left = 0;
    for (right, current) in pair.iter().enumerate() {
        let syn = current.packet;
        while syn.time - pair[left].packet.time > SWEEP_WINDOW {
            let port = pair[left].packet.dst.port();
            let count = counts
                .get_mut(&port)
                .expect("left edge is in the active window");
            *count -= 1;
            if *count == 0 {
                counts.remove(&port);
            }
            left += 1;
        }
        *counts.entry(syn.dst.port()).or_default() += 1;
        if counts.len() == PORTS {
            let evidence = pair[left..=right]
                .iter()
                .copied()
                .filter(|a| counts.remove(&a.packet.dst.port()).is_some())
                .collect();
            return Some(Finding {
                rule: Rule::Sweep,
                evidence,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Packet, Protocol};

    fn syn(ms: u64, port: u16) -> Syn {
        Syn {
            packet: Packet {
                frame: ms + 1,
                time: Duration::from_millis(ms),
                src: "192.0.2.1:50000".parse().unwrap(),
                dst: ([198, 51, 100, 2], port).into(),
                length: 54,
                payload_len: 0,
                protocol: Protocol::Tcp("SYN"),
                tcp_sequence: 17,
            },
            acknowledgment: None,
        }
    }

    fn response(ms: u64, ack: u32) -> Syn {
        let mut event = syn(ms, 443);
        std::mem::swap(&mut event.packet.src, &mut event.packet.dst);
        event.acknowledgment = Some(ack);
        event
    }

    #[test]
    fn sorts_by_time_and_deduplicates_both_sides() {
        let starts = attempts(vec![
            response(120, 18),
            syn(40, 443),
            response(80, 18),
            syn(20, 443),
        ]);
        assert_eq!(starts.len(), 1);
        assert_eq!(starts[0].packet.frame, 21);
        assert_eq!(starts[0].reply, Some(81));
    }

    #[test]
    fn enforces_ack_number_deadline_and_sequence_wrap() {
        let a = attempts(vec![syn(0, 443), response(1, 99), response(10_001, 18)]);
        assert!(a[0].reply.is_none());
        let mut start = syn(0, 443);
        start.packet.tcp_sequence = u32::MAX;
        let a = attempts(vec![start, response(10_000, 0)]);
        assert_eq!(a[0].reply, Some(10_001));
    }

    fn series(gaps: &[u64], replies: bool) -> Vec<Finding> {
        let mut events = Vec::new();
        let mut ms = 0;
        for gap in std::iter::once(&0).chain(gaps) {
            ms += gap;
            let mut start = syn(ms, 443);
            start.packet.tcp_sequence = ms as u32;
            events.push(start);
            if replies {
                events.push(response(ms + 1, ms as u32 + 1));
            }
        }
        findings(attempts(events))
    }

    #[test]
    fn scheduled_polling_is_also_flagged() {
        let hits = series(&[5000; 8], true);
        assert_eq!(hits.len(), 1);
        assert!(matches!(hits[0].rule, Rule::Beacon { mean: 5.0, cv: 0.0 }));
        assert_eq!(hits[0].evidence().len(), STARTS);
    }

    #[test]
    fn rejects_sparse_unanswered_fast_and_irregular_traffic() {
        assert!(series(&[60000; 6], true).is_empty());
        assert!(series(&[60000; 7], false).is_empty());
        assert!(series(&[4999; 7], true).is_empty());
        assert!(series(&[5000, 90000, 6000, 120000, 8000, 12000, 80000], true).is_empty());
    }

    #[test]
    fn mail_attempts_count_distinct_destinations_per_client_and_keep_replies() {
        let mut events: Vec<_> = (0..MAIL_HOSTS)
            .map(|i| {
                let mut s = syn(1000 * i as u64, if i % 2 == 0 { 465 } else { 587 });
                s.packet.dst.set_ip([198, 51, 100, i as u8 + 1].into());
                s
            })
            .collect();
        let mut ack = response(10, 18);
        ack.packet.src = events[0].packet.dst;
        events.push(ack);
        let mut starts = attempts(events);
        let hits = findings(starts.clone());
        assert_eq!(hits.len(), 1);
        assert!(matches!(hits[0].rule, Rule::MailFanout));
        assert_eq!(hits[0].evidence()[0].reply, Some(11));
        let last = starts[MAIL_HOSTS - 1].packet;
        for change in ["late", "duplicate", "different client", "other port"] {
            let mut p = last;
            match change {
                "late" => p.time = MAIL_WINDOW + Duration::from_millis(1),
                "duplicate" => p.dst.set_ip(starts[0].packet.dst.ip()),
                "different client" => p.src.set_ip([192, 0, 2, 33].into()),
                _ => p.dst.set_port(443),
            }
            starts[MAIL_HOSTS - 1].packet = p;
            assert!(findings(starts.clone()).is_empty(), "{change}");
        }
    }

    #[test]
    fn sustained_retries_require_distinct_ports_and_no_matched_replies() {
        let run = |gap, distinct| {
            let starts = (0..UNANSWERED)
                .map(|i| {
                    let mut s = syn(i as u64 * gap, 443);
                    s.packet
                        .dst
                        .set_ip([198, 51, 100, 1 + (i % 3) as u8].into());
                    if distinct {
                        s.packet.src.set_port(50000 + i as u16);
                    }
                    s.packet.tcp_sequence = i as u32;
                    s
                })
                .collect();
            attempts(starts)
        };
        let mut starts = run(4000, true);
        let hits = service_patterns(&starts);
        assert!(matches!(hits[0].rule, Rule::Unanswered { peers: 3 }));
        assert_eq!(hits[0].evidence().len(), UNANSWERED);
        starts[5].reply = Some(88);
        assert!(service_patterns(&starts).is_empty());
        assert!(service_patterns(&run(100, true)).is_empty());
        assert!(service_patterns(&run(4000, false)).is_empty());
        assert!(service_patterns(&run(91_000, true)).is_empty());
    }

    #[test]
    fn smb_burst_needs_repeated_answered_starts_to_each_of_four_peers() {
        let mut starts = attempts(
            (0..SMB_STARTS)
                .map(|i| {
                    let mut s = syn(i as u64 * 500, 445);
                    s.packet
                        .dst
                        .set_ip([198, 51, 100, (i % SMB_PEERS) as u8 + 1].into());
                    s.packet.src.set_port(40000 + i as u16);
                    s
                })
                .collect(),
        );
        for a in &mut starts {
            a.reply = Some(a.packet.frame + 1);
        }
        let hits = service_patterns(&starts);
        assert!(matches!(hits[0].rule, Rule::SmbBurst));
        assert!(hits[0].evidence().iter().all(|e| e.reply.is_some()));
        for change in [
            "one host",
            "late",
            "port",
            "reused",
            "missing",
            "single contact",
        ] {
            let mut w = starts.clone();
            match change {
                "one host" => w
                    .iter_mut()
                    .for_each(|a| a.packet.dst = starts[0].packet.dst),
                "late" => {
                    w.last_mut().unwrap().packet.time = SWEEP_WINDOW + Duration::from_millis(1)
                }
                "port" => w[0].packet.dst.set_port(443),
                "reused" => w[0].packet.src = starts[1].packet.src,
                "missing" => w[0].reply = None,
                _ => {
                    w[0].packet.dst = starts[1].packet.dst;
                    w[4].packet.dst = starts[1].packet.dst;
                }
            }
            assert!(service_patterns(&w).is_empty(), "{change}");
        }
    }

    #[test]
    fn tcp_fanout_needs_distinct_peers_and_few_replies_on_one_service() {
        let mut starts = attempts(
            (0..TCP_HOSTS)
                .map(|i| {
                    let mut s = syn(i as u64 * 1000, 443);
                    s.packet.dst.set_ip([198, 51, 100, i as u8 + 1].into());
                    s
                })
                .collect(),
        );
        for entry in &mut starts[..MAX_REPLIES] {
            entry.reply = Some(entry.packet.frame + 1);
        }
        let last = TCP_HOSTS - 1;
        starts[last].packet.time = TCP_WINDOW;
        let hits = service_patterns(&starts);
        assert!(matches!(hits[0].rule, Rule::TcpFanout));
        assert_eq!(hits[0].evidence().len(), TCP_HOSTS);
        assert_eq!(hits[0].evidence()[0].reply, Some(2));
        for change in ["late", "duplicate", "port", "source", "reply"] {
            let mut altered = starts.clone();
            match change {
                "late" => altered[last].packet.time += Duration::from_millis(1),
                "duplicate" => altered[last].packet.dst = starts[0].packet.dst,
                "port" => altered[last].packet.dst.set_port(80),
                "source" => altered[last].packet.src.set_ip([192, 0, 2, 33].into()),
                _ => altered[last].reply = Some(99),
            }
            assert!(service_patterns(&altered).is_empty(), "{change}");
        }
    }

    fn sweep(count: u16, span_ms: u64) -> Vec<Finding> {
        let events = (1..=count)
            .map(|port| {
                let time = span_ms * u64::from(port - 1) / u64::from(count - 1);
                syn(time, port)
            })
            .collect();
        findings(attempts(events))
    }

    #[test]
    fn sweep_counts_only_distinct_ports_in_an_inclusive_window() {
        assert_eq!(sweep(20, 10000).len(), 1);
        assert!(sweep(19, 10000).is_empty());
        assert!(sweep(20, 10001).is_empty());
        let retries = (0..20).map(|i| syn(i, 443)).collect();
        assert!(findings(attempts(retries)).is_empty());
    }

    #[test]
    fn expired_duplicate_does_not_remove_a_port_still_in_the_window() {
        let mut events = vec![syn(0, 1)];
        let mut repeated = syn(1000, 1);
        repeated.packet.tcp_sequence += 1;
        events.push(repeated);
        events.extend((2..=20).map(|port| syn(11000, port)));
        let hits = findings(attempts(events));
        assert_eq!(hits[0].first().frame, 1001);
        assert_eq!(hits[0].evidence().len(), 20);
    }
}
