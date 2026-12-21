//! Offline packet metadata and behavioral checks. No capture bytes leave the reader.
mod activity;
mod capture;
pub mod demo;
mod detect;
mod finding;
mod intelligence;
mod model;
pub mod report;
mod streams;
mod watchlist;

pub use activity::{Activity, FileKind, HexField, HttpsRedirect, Message};
pub use capture::{Conversation, Packet, Protocol, Stats};
pub use finding::{Evidence, Finding, Rule};
pub use model::{Baseline, ModelStats, Trainer};
pub use watchlist::Watchlist;

use std::{
    cmp::Reverse,
    io::{self, Read},
};

pub struct Analysis {
    pub stats: Stats,
    pub packets: Vec<Packet>,
    pub findings: Vec<Finding>,
    pub activity: Vec<Activity>,
    pub conversations: Vec<Conversation>,
    review_note: Option<String>,
}

pub fn analyze(input: impl Read) -> io::Result<Analysis> {
    analyze_with_watchlist(input, Watchlist::default())
}

pub fn analyze_with_watchlist(input: impl Read, watchlist: Watchlist) -> io::Result<Analysis> {
    analyze_with_model(input, watchlist, None)
}

pub fn analyze_with_model(
    input: impl Read,
    mut watchlist: Watchlist,
    model: Option<&Baseline>,
) -> io::Result<Analysis> {
    let capture::Capture {
        mut stats,
        packets,
        events,
        mut traffic,
        observations,
        conversations,
        ..
    } = capture::read_capture(input, &mut watchlist, model.is_some())?;
    traffic
        .activity
        .sort_unstable_by_key(|a| (a.packet.time, a.packet.frame));
    let attempts = detect::attempts(events);
    stats.attempts = attempts.len();
    stats.replies = attempts.iter().filter(|a| a.reply.is_some()).count();
    let mut findings = Vec::new();
    if let (Some(model), Some(rows)) = (model, observations) {
        stats.ml = Some(model.review(rows, &attempts, &traffic.activity, &mut findings));
    }
    stats.segments_limited = traffic.segments_limited;
    let review_note = intelligence::review(&mut traffic, attempts, &mut findings);
    stats.indicators = watchlist.len();
    if stats.indicators > 0 {
        watchlist.review(&traffic.activity, &mut findings);
    }
    let key = |hit: &Finding| {
        (
            !hit.priority(),
            Reverse(hit.ml_rank()),
            hit.first().time,
            hit.first().frame,
            hit.title(),
        )
    };
    findings.sort_by(|a, b| {
        key(a).cmp(&key(b)).then_with(|| {
            a.evidence()
                .iter()
                .map(|e| e.packet.frame)
                .cmp(b.evidence().iter().map(|e| e.packet.frame))
        })
    });
    let mut conversations: Vec<_> = conversations.into_values().collect();
    conversations.sort_unstable_by_key(|c| (Reverse(c.bytes()), c.a, c.b, c.transport));
    Ok(Analysis {
        stats,
        packets,
        findings,
        activity: traffic.activity,
        conversations,
        review_note,
    })
}

impl Analysis {
    pub fn coverage_note(&self) -> &str {
        self.review_note
            .as_deref()
            .unwrap_or("Encrypted or split messages can limit visibility.")
    }

    pub fn activity_index(&self, p: Packet) -> Option<usize> {
        self.activity
            .binary_search_by_key(&(p.time, p.frame), |a| (a.packet.time, a.packet.frame))
            .ok()
    }

    pub fn detail(&self, hit: &Finding, evidence: &Evidence) -> String {
        let p = evidence.packet;
        if matches!(hit.rule, Rule::RdpReconnects { .. }) && evidence.reply.is_none() {
            return if p.dst == hit.first().dst {
                "RDP connection request".into()
            } else {
                "RDP connection confirm".into()
            };
        }
        if matches!(hit.rule, Rule::BinaryChannel) {
            let role = if p.src == hit.first().dst {
                "Framed reply"
            } else if p.frame == hit.first().frame || p.frame == hit.evidence()[3].packet.frame {
                "Message header"
            } else {
                "Message body"
            };
            return format!("{role} · {} B payload", p.payload_len);
        }
        if matches!(hit.rule, Rule::MiningJob) {
            let message = if p.frame == hit.first().frame {
                "JSON-RPC login"
            } else {
                "Mining job reply · OK"
            };
            return format!("{message} · {} B payload", p.payload_len);
        }
        if hit.is_syn() || evidence.reply.is_some() {
            return evidence.reply.map_or_else(
                || "SYN-ACK unseen".into(),
                |frame| format!("SYN-ACK #{frame}"),
            );
        }
        if let Some(index) = self.activity_index(p) {
            return self.activity[index].message.detail();
        }
        if matches!(
            hit.rule,
            Rule::TlsCheckins { .. } | Rule::LookupTlsCheckins { .. } | Rule::PeTlsCheckins { .. }
        ) {
            return format!("TLS application data · {} B payload", p.payload_len);
        }
        if matches!(
            hit.rule,
            Rule::TlsRecordBursts { .. }
                | Rule::TlsRecordPolling { .. }
                | Rule::TlsHeartbeat { .. }
                | Rule::RotatingTlsCheckins { .. }
                | Rule::PeTlsCallback
        ) {
            return format!("TLS application record · {} B payload", p.payload_len);
        }
        match p.protocol {
            Protocol::Fragment => format!("IP fragment · {} B on wire", p.length),
            Protocol::Icmp { kind, code } => {
                format!("ICMP type {kind} code {code} · {} B on wire", p.length)
            }
            Protocol::Udp => format!("UDP · {} B on wire", p.length),
            Protocol::Tcp(flag) => format!(
                "TCP {flag} · {} B payload · {} B on wire",
                p.payload_len, p.length
            ),
        }
    }
}
