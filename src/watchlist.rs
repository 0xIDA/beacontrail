//! Exact, user-supplied indicators. Keep one example frame per match.
use crate::{Activity, Finding, Message, Packet, Rule};
use std::{
    collections::BTreeMap,
    io::{self, Read},
    net::IpAddr,
};

#[derive(Default)]
struct Matches {
    first: Option<Packet>,
    count: u64,
}

impl Matches {
    fn record(&mut self, packet: Packet) {
        self.count += 1;
        if self
            .first
            .is_none_or(|p| (packet.time, packet.frame) < (p.time, p.frame))
        {
            self.first = Some(packet);
        }
    }
}

#[derive(Default)]
pub struct Watchlist {
    ips: BTreeMap<IpAddr, Matches>,
    domains: BTreeMap<String, Matches>,
}

impl Watchlist {
    pub fn read(input: impl Read) -> io::Result<Self> {
        let mut text = String::new();
        input.take(1_048_577).read_to_string(&mut text)?;
        if text.len() > 1_048_576 {
            return Err(io::Error::other("Watchlist exceeds 1 MiB"));
        }
        let mut list = Self::default();
        for (index, line) in text.lines().enumerate() {
            let entry = line.trim();
            if entry.is_empty() || entry.starts_with('#') {
                continue;
            }
            if let Ok(ip) = entry.parse::<IpAddr>() {
                list.ips.entry(ip).or_default();
                continue;
            }
            let name = entry.strip_suffix('.').unwrap_or(entry);
            if name.len() > 253
                || !name.contains('.')
                || !name.bytes().any(|b| b.is_ascii_alphabetic())
                || !name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Expected one IP address or domain on watchlist line {}",
                        index + 1
                    ),
                ));
            }
            list.domains.entry(name.to_ascii_lowercase()).or_default();
        }
        if list.len() == 0 {
            return Err(io::Error::other("Watchlist contains no indicators"));
        }
        Ok(list)
    }

    pub(crate) fn len(&self) -> usize {
        self.ips.len() + self.domains.len()
    }

    pub(crate) fn observe(&mut self, packet: Packet) {
        if self.ips.is_empty() {
            return;
        }
        let (src, dst) = (packet.src.ip(), packet.dst.ip());
        if let Some(hit) = self.ips.get_mut(&src) {
            hit.record(packet);
        }
        if src != dst
            && let Some(hit) = self.ips.get_mut(&dst)
        {
            hit.record(packet);
        }
    }

    pub(crate) fn review(mut self, events: &[Activity], findings: &mut Vec<Finding>) {
        for event in events {
            let name = match &event.message {
                Message::Request { host, .. } => host
                    .rsplit_once(':')
                    .filter(|(_, port)| port.parse::<u16>().is_ok())
                    .map_or(host.as_str(), |(host, _)| host),
                Message::Dns { name, .. } | Message::Tls(name) => name,
                Message::Response { .. }
                | Message::ContactFormBody { .. }
                | Message::FilePrefix { .. }
                | Message::BinaryPrefix { .. }
                | Message::WarningText { .. }
                | Message::FontPrompt { .. }
                | Message::IrcUser
                | Message::IrcWelcome
                | Message::IrcJoin
                | Message::TlsNoSni => {
                    continue;
                }
            };
            if let Some(hit) = self.domains.get_mut(name.strip_suffix('.').unwrap_or(name)) {
                hit.record(event.packet);
            }
        }
        let ips = self
            .ips
            .into_iter()
            .filter(|(_, hits)| hits.count > 0)
            .map(|(ip, hits)| (ip.to_string(), hits));
        for (indicator, hits) in ips.chain(self.domains) {
            if let Some(first) = hits.first {
                findings.push(Finding::new(
                    Rule::Watchlist {
                        indicator,
                        count: hits.count,
                    },
                    [first],
                ));
            }
        }
    }
}
