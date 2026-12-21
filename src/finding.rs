use crate::{
    FileKind, Packet,
    detect::{
        MAIL_HOSTS, MAIL_WINDOW, MAX_CV, MAX_REPLIES, MIN_MEAN, PORTS, RETRY_GAP, SMB_PEERS,
        SMB_STARTS, STARTS, SWEEP_WINDOW, TCP_HOSTS, TCP_WINDOW, UNANSWERED,
    },
    intelligence::{
        BURST_POSTS, BURST_SECS, CALLBACK_GETS, CALLBACK_PORTS, CALLBACK_SECS, CHAIN_SECS,
        CHECKIN_CV, CORRELATION_SECS, CYCLES, DNS_SECS, FAILURES, FANOUT_HOSTS, FANOUT_SECS,
        GAP_TOLERANCE, HEX_EXCHANGES, LARGE_POST, LARGE_TEXT, LOOKUP_SECS, MAX_ROUND_SECS,
        MIN_POST_PERIOD, MIN_TLS_GAP, MIN_TLS_PERIOD, PE_ROUNDS, POST_BURST_SECS,
        POST_FANOUT_HOSTS, POST_PEERS, POST_SECS, POSTS, ROTATION_SECS, SESSION_SECS, SHORT_CV,
        SHORT_RUN, TLS_BURST, TLS_PEERS, TLS_ROUNDS, TLS_SECS, TLS_STARTS, UNTYPED_BYTES,
        UPLOAD_PEERS,
    },
    streams::{LOOKUP_CV, LOOKUP_GAP, RECONNECTS, TLS_DRIFT, TLS_INTERVAL, TURNAROUND},
};
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
pub struct Evidence {
    pub packet: Packet,
    pub reply: Option<u64>,
}

#[derive(Debug)]
pub enum Rule {
    Anomaly {
        host: std::net::IpAddr,
        service: bool,
        title: &'static str,
        feature: &'static str,
        observed: f64,
        typical: f64,
        distance: f64,
        cutoff: f64,
    },
    Watchlist {
        indicator: String,
        count: u64,
    },
    Beacon {
        mean: f64,
        cv: f64,
    },
    RdpReconnects {
        mean: f64,
        cv: f64,
    },
    Sweep,
    MailFanout,
    TcpFanout,
    SmbBurst,
    BinaryFanout,
    FormFanout,
    BinaryGets,
    FakeWarning,
    FontPrompt,
    FlashPair,
    ContactAfterDownload {
        status: u16,
    },
    PeThenIrc,
    PeCallbackPorts,
    PeTlsCallback,
    PeHttpCallback,
    PeBinaryPosts {
        status: u16,
    },
    ContactForm,
    DeviceProfile,
    PeTlsCheckins {
        mean: f64,
        cv: f64,
    },
    RotatingTlsCheckins {
        mean: f64,
        cv: f64,
    },
    DirectScript,
    DocumentRedirect,
    DownloadCallback,
    UploadCallback {
        peers: usize,
        bytes: usize,
    },
    BinaryCallback,
    StagedReplies {
        sizes: [u64; 3],
    },
    PageRedirect,
    KeyReply,
    LookupTlsCheckins {
        mean: f64,
        cv: f64,
    },
    HttpCycle {
        peers: usize,
        period: f64,
    },
    HexCheckins {
        query: bool,
        bytes: usize,
        peers: usize,
    },
    Checkins {
        mean: f64,
        cv: f64,
        size: u64,
        bytes: usize,
    },
    TlsCheckins {
        mean: f64,
        cv: f64,
        bytes: usize,
    },
    TlsHeartbeat {
        period: Duration,
        bytes: usize,
    },
    DirectPolling {
        status: u16,
        mean: f64,
        cv: f64,
    },
    Unanswered {
        peers: usize,
    },
    Heartbeat {
        mean: f64,
        cv: f64,
        bytes: usize,
    },
    Reconnect {
        mean: f64,
        cv: f64,
        sent: usize,
        received: usize,
    },
    RatFraming,
    BinaryChannel,
    BinaryHtml,
    BinaryHtmlPolling {
        mean: f64,
        cv: f64,
        paired: bool,
    },
    RedirectPolling {
        mean: f64,
        cv: f64,
    },
    FileRedirect {
        extension: String,
    },
    AccountRedirect,
    MalformedForm,
    MiningJob,
    TlsPolling {
        mean: f64,
        cv: f64,
    },
    TlsRotation,
    TlsCycle {
        peers: usize,
        period: f64,
    },
    ChangingSni,
    TlsBurst,
    TlsDoubleGap {
        median: f64,
        long: f64,
    },
    TlsRounds {
        mean: f64,
        cv: f64,
    },
    TlsRecordPolling {
        mean: f64,
        cv: f64,
    },
    TlsRecordBursts {
        bytes: usize,
    },
    PairedUploads {
        prior: u64,
        size: u64,
    },
    RepeatedUpload {
        size: u64,
    },
    PeThenPost,
    ZipThenPost,
    PeThenRounds {
        mean: f64,
        cv: f64,
    },
    ArchiveChain,
    PeThenTls {
        mean: f64,
        cv: f64,
    },
    OnionGateway,
    IpLookupThenContact {
        tls: bool,
    },
    LookupPolling {
        mean: f64,
        cv: f64,
        size: u64,
    },
    PostSequence {
        binary: bool,
    },
    RemoteAccess,
    BinaryRotation {
        size: u64,
    },
    RejectedPolling {
        status: u16,
        mean: f64,
        cv: f64,
    },
    RetryPolling {
        status: u16,
        mean: f64,
        cv: f64,
    },
    HttpPolling {
        mean: f64,
        cv: f64,
    },
    PePolling {
        mean: f64,
        cv: f64,
    },
    PostPolling {
        mean: f64,
        cv: f64,
        size: u64,
    },
    PostRotation {
        size: u64,
    },
    PostBurst {
        size: u64,
    },
    Download {
        kind: FileKind,
        host: String,
        name: String,
        size: Option<u64>,
    },
    DownloadChain,
    ScriptThenPe,
    PeThenUdp {
        hosts: usize,
        port: u16,
        delay: Duration,
    },
    Fanout {
        hosts: usize,
        bursts: usize,
        packets: usize,
    },
    DirectPost {
        name: String,
        peers: usize,
    },
    NameFailures,
}

#[derive(Debug)]
pub struct Finding {
    pub rule: Rule,
    pub(crate) evidence: Vec<Evidence>,
}

impl Finding {
    pub(crate) fn new(rule: Rule, packets: impl IntoIterator<Item = Packet>) -> Self {
        let evidence = packets
            .into_iter()
            .map(|packet| Evidence {
                packet,
                reply: None,
            })
            .collect();
        Self { rule, evidence }
    }

    pub fn evidence(&self) -> &[Evidence] {
        &self.evidence
    }

    pub fn threshold_label(&self) -> &'static str {
        if matches!(self.rule, Rule::Anomaly { .. }) {
            "Model"
        } else {
            "Rule"
        }
    }

    pub(crate) fn ml_rank(&self) -> u64 {
        match self.rule {
            Rule::Anomaly {
                distance, cutoff, ..
            } => (distance / cutoff).to_bits(),
            _ => 0,
        }
    }

    pub fn first(&self) -> Packet {
        self.evidence[0].packet
    }
    pub fn span(&self) -> Duration {
        self.evidence
            .last()
            .expect("findings include evidence")
            .packet
            .time
            - self.first().time
    }

    pub fn priority(&self) -> bool {
        matches!(
            self.rule,
            Rule::DownloadChain
                | Rule::ScriptThenPe
                | Rule::PeThenPost
                | Rule::ZipThenPost
                | Rule::PeThenRounds { .. }
                | Rule::PeThenTls { .. }
                | Rule::PeThenUdp { .. }
                | Rule::Watchlist { .. }
                | Rule::RatFraming
                | Rule::BinaryChannel
                | Rule::HttpCycle { .. }
                | Rule::Checkins { .. }
                | Rule::TlsCheckins { .. }
                | Rule::LookupTlsCheckins { .. }
                | Rule::PeThenIrc
                | Rule::PePolling { .. }
                | Rule::PeCallbackPorts
                | Rule::PeTlsCallback
                | Rule::PeHttpCallback
                | Rule::PeTlsCheckins { .. }
                | Rule::RotatingTlsCheckins { .. }
                | Rule::PeBinaryPosts { .. }
                | Rule::DownloadCallback
                | Rule::UploadCallback { .. }
                | Rule::BinaryCallback
                | Rule::StagedReplies { .. }
                | Rule::TlsHeartbeat { .. }
                | Rule::DirectPolling { status: 200, .. }
                | Rule::BinaryHtmlPolling { .. }
                | Rule::RedirectPolling { .. }
                | Rule::PairedUploads { .. }
                | Rule::Download {
                    kind: FileKind::ImageMismatch | FileKind::EncodedPe,
                    ..
                }
                | Rule::IpLookupThenContact { .. }
                | Rule::LookupPolling { .. }
        )
    }

    pub fn is_syn(&self) -> bool {
        matches!(
            self.rule,
            Rule::Beacon { .. }
                | Rule::Sweep
                | Rule::Unanswered { .. }
                | Rule::MailFanout
                | Rule::TcpFanout
                | Rule::SmbBurst
        )
    }

    pub fn filter_label(&self) -> &'static str {
        match self.rule {
            Rule::Anomaly { .. } => "Sample frames from the unusual window",
            Rule::Watchlist { .. } => "First matching frame",
            Rule::HexCheckins { .. } if self.evidence.len() > HEX_EXCHANGES * 2 => {
                "First matching window and later new peers"
            }
            Rule::TlsRounds { .. } => "First two ClientHellos per round",
            Rule::TlsRecordBursts { .. } => "First two matched sessions per burst",
            Rule::PeThenRounds { .. } => "PE and first two ClientHellos per round",
            Rule::PostPolling { .. } if self.evidence.len() > SHORT_RUN => {
                "Prior binary POST and polling frames"
            }
            Rule::Fanout { .. } => "Sample frames at UDP burst edges",
            Rule::PeThenUdp { .. } => "HTTP frames and UDP burst edges",
            _ => "Evidence frames",
        }
    }

    pub fn filter(&self) -> String {
        let frames: Vec<_> = self
            .evidence
            .iter()
            .map(|a| a.packet.frame.to_string())
            .collect();
        format!("frame.number in {{{}}}", frames.join(", "))
    }

    pub fn route(&self) -> String {
        let p = self.first();
        let src = p.src.ip();
        match self.rule {
            Rule::Anomaly {
                host,
                service: false,
                ..
            } => format!("{host}  ·  5 min host window"),
            Rule::Anomaly { service: true, .. } => {
                let window = if p.protocol == crate::Protocol::Udp {
                    "UDP  ·  2 h window"
                } else {
                    "TCP  ·  30 min window"
                };
                format!("{src} → {}  {window}", p.dst)
            }
            Rule::Watchlist { .. } => {
                let (src, dst) = p.endpoints();
                format!("First match  ·  {src} → {dst}")
            }
            Rule::Sweep => format!("{src} → {}  TCP", p.dst.ip()),
            Rule::MailFanout => format!("{src} → {MAIL_HOSTS} IPs on mail submission ports"),
            Rule::TcpFanout => format!("{src} → {TCP_HOSTS} IPs on TCP/{}", p.dst.port()),
            Rule::SmbBurst => format!("{src} → multiple hosts on TCP/445"),
            Rule::BinaryFanout | Rule::FormFanout => {
                format!(
                    "{src} → {POST_FANOUT_HOSTS} HTTP hosts on TCP/{}",
                    p.dst.port()
                )
            }
            Rule::TlsHeartbeat { .. } => format!("{} → {}  TLS", p.src, p.dst),
            Rule::PostRotation { .. } => format!("{src} → {POST_PEERS} IPs with one HTTP Host"),
            Rule::BinaryRotation { .. } | Rule::RejectedPolling { .. } => {
                format!("Client {src}  ·  one HTTP host across connections")
            }
            Rule::Fanout { hosts, .. } => {
                format!("{src} → {hosts} destinations  UDP/{}", p.dst.port())
            }
            Rule::DownloadChain | Rule::ArchiveChain | Rule::ScriptThenPe => {
                format!("Client {src}  ·  HTTP download sequence")
            }
            Rule::PeThenUdp { port, .. } => format!("Client {src}  ·  HTTP → UDP/{port}"),
            Rule::PeCallbackPorts => format!(
                "Client {src}  ·  HTTP → TCP to {}",
                self.evidence[2].packet.dst.ip()
            ),
            Rule::PeTlsCallback => format!(
                "Client {src}  ·  HTTP → IP check → TLS to {}",
                self.evidence[4].packet.dst
            ),
            Rule::PeHttpCallback => format!(
                "Client {src}  ·  PE → IP check → POST to {}",
                self.evidence[4].packet.dst
            ),
            Rule::PeBinaryPosts { .. } => {
                let first = self.evidence[2].packet.dst;
                let second = self.evidence[4].packet.dst;
                if first == second {
                    format!("Client {src}  ·  HTTP → two POSTs to {first}")
                } else {
                    format!("Client {src}  ·  POSTs to {first} and {second}")
                }
            }
            Rule::PeThenPost | Rule::ZipThenPost => format!(
                "Client {src}  ·  HTTP → POST to {}",
                self.evidence[2].packet.dst
            ),
            Rule::PeThenTls { .. } | Rule::PeTlsCheckins { .. } | Rule::PeThenRounds { .. } => {
                format!(
                    "Client {src}  ·  HTTP → TLS to {}",
                    self.evidence[2].packet.dst
                )
            }
            Rule::RepeatedUpload { .. } => {
                format!("{src} → {UPLOAD_PEERS} distinct hosts and IPs  HTTP")
            }
            Rule::PairedUploads { .. } => format!(
                "{src} → {} and {}  HTTP",
                p.dst.ip(),
                self.evidence[1].packet.dst.ip()
            ),
            Rule::NameFailures => format!("Client {}  ·  DNS", p.dst.ip()),
            Rule::RdpReconnects { .. } => format!("{src} → {}  RDP", p.dst),
            Rule::DirectPost { peers: 1, .. } => format!("{src} → {}  HTTP", p.dst.ip()),
            Rule::DirectPost { peers, .. } => format!("{src} → {peers} destination IPs  HTTP"),
            Rule::Beacon { .. } | Rule::Unanswered { peers: 1 } => {
                format!("{src} → {}  TCP", p.dst)
            }
            Rule::Unanswered { peers } => {
                format!("{src} → {peers} destinations  TCP/{}", p.dst.port())
            }
            Rule::Heartbeat { .. } | Rule::RatFraming | Rule::MiningJob | Rule::BinaryChannel => {
                format!("{} ↔ {}  TCP", p.src, p.dst)
            }
            Rule::Reconnect { .. } => format!("{src} ↔ {}  TCP", p.dst),
            Rule::TlsPolling { .. }
            | Rule::TlsCheckins { .. }
            | Rule::TlsRecordPolling { .. }
            | Rule::TlsRecordBursts { .. }
            | Rule::TlsBurst
            | Rule::TlsRounds { .. }
            | Rule::TlsDoubleGap { .. } => format!("{src} → {}  TLS", p.dst),
            Rule::ChangingSni => format!("Client {src}  ·  TLS to {} IPs", self.evidence.len()),
            Rule::TlsRotation | Rule::RotatingTlsCheckins { .. } => {
                format!("Client {src}  ·  TLS to {TLS_PEERS} IPs")
            }
            Rule::TlsCycle { peers, .. } => format!("Client {src}  ·  TLS to {peers} IPs in order"),
            Rule::OnionGateway => format!("Client {src}  ·  repeated TLS server name"),
            Rule::RedirectPolling { .. }
            | Rule::FileRedirect { .. }
            | Rule::AccountRedirect
            | Rule::DocumentRedirect => {
                format!(
                    "{src} → {} then TLS to {}",
                    p.dst, self.evidence[2].packet.dst
                )
            }
            Rule::HttpCycle { peers, .. } => {
                format!("Client {src}  ·  HTTP to {peers} IPs in order")
            }
            Rule::UploadCallback { peers, .. } => {
                format!("Client {src}  ·  download then one HTTP host on {peers} IPs")
            }
            Rule::HexCheckins { peers: 1, .. } => format!("{src} → {}  HTTP", p.dst),
            Rule::HexCheckins { peers, .. } => {
                format!("{src} → {peers} IPs on TCP/{}", p.dst.port())
            }
            Rule::ContactAfterDownload { .. } => format!(
                "Client {src}  ·  {} then {}",
                p.dst.ip(),
                self.evidence[self.evidence.len() - 2].packet.dst
            ),
            Rule::PageRedirect
            | Rule::PeThenIrc
            | Rule::DownloadCallback
            | Rule::LookupTlsCheckins { .. }
            | Rule::IpLookupThenContact { .. }
            | Rule::LookupPolling { .. } => format!(
                "Client {src}  ·  {} then {}",
                p.dst.ip(),
                self.evidence[2].packet.dst
            ),
            Rule::BinaryCallback => format!(
                "Client {src}  ·  {} → {} → {}",
                p.dst.ip(),
                self.evidence[2].packet.dst.ip(),
                self.evidence.last().unwrap().packet.src.ip()
            ),
            Rule::Download { .. }
            | Rule::ContactForm
            | Rule::DeviceProfile
            | Rule::DirectScript
            | Rule::StagedReplies { .. }
            | Rule::KeyReply
            | Rule::FakeWarning
            | Rule::FontPrompt
            | Rule::FlashPair
            | Rule::Checkins { .. }
            | Rule::BinaryGets
            | Rule::DirectPolling { .. }
            | Rule::BinaryHtml
            | Rule::BinaryHtmlPolling { .. }
            | Rule::RetryPolling { .. }
            | Rule::MalformedForm
            | Rule::RemoteAccess
            | Rule::HttpPolling { .. }
            | Rule::PePolling { .. }
            | Rule::PostSequence { .. }
            | Rule::PostBurst { .. }
            | Rule::PostPolling { .. } => {
                format!("{src} → {}  HTTP", p.dst)
            }
        }
    }

    pub fn title(&self) -> &'static str {
        match self.rule {
            Rule::Anomaly { title, .. } => title,
            Rule::Watchlist { .. } => "Local watchlist match",
            Rule::Beacon { .. } => "Possible C2 beaconing",
            Rule::RdpReconnects { .. } => "Periodic Remote Desktop connections",
            Rule::Unanswered { peers: 1 } => "Repeated TCP starts without a SYN-ACK",
            Rule::Unanswered { .. } => "TCP retries across hosts without a SYN-ACK",
            Rule::Heartbeat { .. } => "Possible C2 heartbeat on one TCP connection",
            Rule::TlsHeartbeat { .. } => "Possible C2 heartbeat inside a TLS session",
            Rule::SmbBurst => "Rapid connections to multiple hosts on TCP/445",
            Rule::BinaryFanout => "Burst of binary POSTs to many hosts",
            Rule::FormFanout => "Burst of form submissions to many hosts",
            Rule::BinaryGets => "Repeated GETs with binary-looking HTML replies",
            Rule::FakeWarning => "Possible fake antivirus warning over HTTP",
            Rule::FontPrompt => "Possible fake font update over HTTP",
            Rule::FlashPair => "Different Flash versions served in quick succession",
            Rule::ContactAfterDownload { .. } => {
                "Binary-looking download followed by Host-only GET"
            }
            Rule::PeThenIrc => "Possible C2 over IRC after a Windows PE download",
            Rule::PeCallbackPorts => "Possible C2 on multiple ports after a PE download",
            Rule::PeTlsCallback => "Possible C2 over TLS after a PE download and IP check",
            Rule::PeHttpCallback => "Possible C2 over HTTP after a PE download and IP check",
            Rule::PeBinaryPosts { .. } => "Possible C2 via binary POSTs after a PE download",
            Rule::ContactForm => "Contact details submitted over cleartext HTTP",
            Rule::DeviceProfile => "Device details in a cleartext HTTP query",
            Rule::PeTlsCheckins { .. } => "Possible C2 polling after a Windows PE download",
            Rule::RotatingTlsCheckins { .. } => "Possible C2 polling across rotating TLS peers",
            Rule::DirectScript => "Web page requests JavaScript from a numeric host",
            Rule::DocumentRedirect => "Numbered PDF link redirects to a different host",
            Rule::DownloadCallback => "Possible C2 callback after a binary-looking download",
            Rule::UploadCallback { .. } => "Possible C2 check-ins and upload after a download",
            Rule::BinaryCallback => "Possible C2 callback after a cross-site POST download",
            Rule::StagedReplies { .. } => "Possible C2 exchange with growing binary replies",
            Rule::PageRedirect => "Short HTML page redirects to another host",
            Rule::KeyReply => "Direct IP POST receives public key markers in HTML",
            Rule::LookupTlsCheckins { .. } => "Possible C2 polling over TLS after an IP lookup",
            Rule::HttpCycle { .. } => "Possible C2 polling across HTTP servers",
            Rule::HexCheckins { .. } => "Possible C2 check-ins with hex fields",
            Rule::Checkins { .. } => "Possible C2 polling with short HTTP replies",
            Rule::TlsCheckins { .. } => "Possible C2 polling with matching TLS replies",
            Rule::DirectPolling { status: 200, .. } => {
                "Possible C2 polling with variable-size POSTs"
            }
            Rule::DirectPolling { .. } => "Periodic direct IP POSTs with 5xx replies",
            Rule::Reconnect { .. } => "Periodic TCP reconnects with matching sizes",
            Rule::RatFraming => "Possible RAT protocol framing",
            Rule::BinaryChannel => "Possible C2 channel with binary framing over TCP",
            Rule::BinaryHtml => "Repeated binary-looking replies labeled as HTML",
            Rule::BinaryHtmlPolling { .. } => {
                "Possible C2 polling with binary-looking HTML replies"
            }
            Rule::RedirectPolling { .. } => "Possible C2 polling across HTTP and TLS",
            Rule::FileRedirect { .. } => "File redirect followed by TLS to another host",
            Rule::AccountRedirect => "Redirect to a deeply nested account-related hostname",
            Rule::MalformedForm => "Malformed multipart POST to a direct IP",
            Rule::MiningJob => "Mining pool login and job assignment",
            Rule::TlsPolling { .. } => "Periodic TLS connections without SNI",
            Rule::TlsRotation => "TLS without SNI across multiple hosts",
            Rule::TlsCycle { .. } => "Possible C2 polling across TLS servers",
            Rule::ChangingSni => "TLS to changing, generated-looking hostnames",
            Rule::TlsBurst => "Rapid TLS reconnects without SNI on a high port",
            Rule::TlsDoubleGap { .. } => "TLS polling without SNI and one longer gap",
            Rule::TlsRounds { .. } => "Possible C2 polling in periodic TLS bursts",
            Rule::TlsRecordPolling { .. } => "Possible C2 polling with matching TLS record sizes",
            Rule::TlsRecordBursts { .. } => "Repeated TLS bursts with matching record sizes",
            Rule::PairedUploads { .. } => "Paired large uploads to the same two hosts",
            Rule::RepeatedUpload { .. } => "Matching large POST sizes across hosts",
            Rule::ZipThenPost => "ZIP with executable name followed by direct IP POST",
            Rule::PeThenPost => "Windows PE followed by a direct IP POST",
            Rule::PeThenTls { .. } => "Windows PE followed by TLS polling without SNI",
            Rule::PeThenRounds { .. } => "Windows PE followed by TLS polling bursts",
            Rule::ArchiveChain => "Archive followed by a large untyped download",
            Rule::OnionGateway => "Repeated TLS contact with an onion-style gateway",
            Rule::IpLookupThenContact { tls: true } => "IP lookup followed by TLS without SNI",
            Rule::LookupPolling { .. } => "Possible C2 polling after an IP lookup",
            Rule::IpLookupThenContact { tls: false } => {
                "IP lookup followed by a POST to another host"
            }
            Rule::PostSequence { binary: true } => "Repeated binary HTTP POSTs",
            Rule::PostSequence { binary: false } => "Repeated HTTP POSTs with 4xx replies",
            Rule::RemoteAccess => "NetSupport Manager remote access traffic",
            Rule::BinaryRotation { .. } => "Binary POSTs switch IPs for one hostname",
            Rule::RejectedPolling { .. } => "Periodic HTTP POSTs with 4xx replies",
            Rule::RetryPolling { .. } => "Periodic POST retries after a size change",
            Rule::HttpPolling { .. } => "Periodic HTTP requests",
            Rule::PePolling { .. } => "Possible C2 polling for Windows executables",
            Rule::PostPolling { .. } => "Possible C2 polling with fixed-size POSTs",
            Rule::PostRotation { .. } => "Matching POSTs to one host across multiple IPs",
            Rule::PostBurst { .. } => "Burst of matching POST sizes across connections",
            Rule::MailFanout => "Mail submission attempts across many hosts",
            Rule::TcpFanout => "TCP attempts across many hosts with few replies",
            Rule::Sweep => "Possible port scan",
            Rule::Download { kind, .. } => kind.title(),
            Rule::DownloadChain => "Attachment followed by a Windows PE",
            Rule::ScriptThenPe => "Script URL followed by a Windows PE",
            Rule::PeThenUdp { .. } => "Windows PE followed by a UDP burst",
            Rule::Fanout { .. } => "UDP burst across many hosts",
            Rule::DirectPost { .. } => "Repeated HTTP POSTs to IP literals",
            Rule::NameFailures => "Burst of failed DNS lookups",
        }
    }

    pub fn measurement(&self) -> String {
        match &self.rule {
            Rule::Anomaly {
                feature,
                observed,
                typical,
                ..
            } => {
                format!("{feature}  {observed:.0} · nearest normal average {typical:.1}")
            }
            Rule::Watchlist { indicator, count } => format!(
                "{count} matching frame{} · {indicator}",
                if *count == 1 { "" } else { "s" }
            ),
            Rule::Beacon { mean, cv } => format!(
                "{STARTS} SYN-ACK replies, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::RdpReconnects { mean, cv } => format!(
                "{STARTS} RDP handshakes, {mean:.2} s mean SYN gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::Unanswered { .. } => format!(
                "{UNANSWERED} starts in {:.1} s, no matching SYN-ACK",
                self.span().as_secs_f64()
            ),
            Rule::Heartbeat { mean, cv, bytes } => format!(
                "{STARTS} × {bytes} B with replies, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::TlsHeartbeat { period, bytes } => format!(
                "{STARTS} × {bytes} B at {:.3} s intervals on one TLS connection",
                period.as_secs_f64()
            ),
            Rule::SmbBurst => format!(
                "{SMB_STARTS} starts with SYN-ACKs in {:.2} s",
                self.span().as_secs_f64()
            ),
            Rule::BinaryFanout | Rule::FormFanout => format!(
                "{POST_FANOUT_HOSTS} hostnames and IPs in {:.2} s",
                self.span().as_secs_f64()
            ),
            Rule::BinaryGets => format!(
                "{SHORT_RUN} GETs with binary-looking HTTP 200 replies in {:.2} s",
                self.span().as_secs_f64()
            ),
            Rule::FakeWarning => "Web page displays an infection warning".into(),
            Rule::FontPrompt => "HTML offers a font update with an EXE download".into(),
            Rule::FlashPair => format!(
                "Two SWF versions on separate connections in {:.2} s",
                self.span().as_secs_f64()
            ),
            Rule::ContactAfterDownload { status } => format!(
                "GET to another IP {:.2} s later, server replied HTTP {status}",
                self.gap_before_last_exchange()
            ),
            Rule::PeCallbackPorts => format!(
                "SYN-ACKs on TCP ports {}, {} and {}",
                self.evidence[2].packet.dst.port(),
                self.evidence[3].packet.dst.port(),
                self.evidence[4].packet.dst.port()
            ),
            Rule::PeTlsCallback => format!(
                "Two TLS exchanges {:.2} s after the PE response",
                (self.evidence[8].packet.time - self.evidence[1].packet.time).as_secs_f64()
            ),
            Rule::PeHttpCallback => format!(
                "Binary-looking HTML reply {:.2} s after the PE response",
                (self.evidence[5].packet.time - self.evidence[1].packet.time).as_secs_f64()
            ),
            Rule::PeBinaryPosts { status } => {
                format!("Two HTTP {status} replies with binary-looking HTML prefixes")
            }
            Rule::ContactForm => "Email, phone and postal fields populated · values omitted".into(),
            Rule::DeviceProfile => {
                "Device identifier and OS markers in a GET request · values omitted".into()
            }
            Rule::PeTlsCheckins { mean, cv } => format!(
                "{TLS_PEERS} × {} B TLS replies, {mean:.2} s mean gap, {:.1}% CV",
                self.evidence.last().unwrap().packet.payload_len,
                cv * 100.0
            ),
            Rule::RotatingTlsCheckins { mean, cv } => format!(
                "{TLS_PEERS} peers replied on high ports, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::DirectScript => {
                "Named page referrer, numeric Host and JavaScript response".into()
            }
            Rule::DocumentRedirect => format!(
                "TLS to the redirect host after {:.2} s",
                (self.evidence[2].packet.time - self.evidence[1].packet.time).as_secs_f64()
            ),
            Rule::PeThenIrc => format!(
                "Cleartext IRC on TCP/{}, channel join {:.2} s after PE",
                self.evidence[2].packet.dst.port(),
                (self.evidence[4].packet.time - self.evidence[1].packet.time).as_secs_f64()
            ),
            Rule::UploadCallback { bytes, .. } => format!(
                "{CALLBACK_GETS} GETs with {bytes} B replies and a multipart POST in {:.2} s",
                (self.evidence.last().unwrap().packet.time - self.evidence[2].packet.time)
                    .as_secs_f64()
            ),
            Rule::DownloadCallback => format!(
                "IP check, POST, GET from {}, binary POST back in {:.2} s",
                self.evidence[4].packet.dst.ip(),
                self.gap_before_last_exchange()
            ),
            Rule::BinaryCallback => format!(
                "Binary POST, download via empty POST, return in {:.2} s",
                self.gap_before_last_exchange()
            ),
            Rule::StagedReplies { sizes: [a, b, c] } => format!(
                "HTTP 200 replies declare {a} → {b} → {c} B in {:.2} s",
                self.span().as_secs_f64()
            ),
            Rule::PageRedirect => format!(
                "Client contacted the target {:.2} s after the HTML response",
                (self.evidence[2].packet.time - self.evidence[1].packet.time).as_secs_f64()
            ),
            Rule::KeyReply => format!(
                "Second POST {:.2} s after the PEM response, both HTTP 200",
                self.gap_before_last_exchange()
            ),
            Rule::LookupTlsCheckins { mean, cv } => format!(
                "3 TLS exchanges, {} B out, {} B back, {mean:.2} s gap, {:.1}% CV",
                self.evidence[self.evidence.len() - 2].packet.payload_len,
                self.evidence.last().unwrap().packet.payload_len,
                cv * 100.0
            ),
            Rule::HexCheckins { query, bytes, .. } => format!(
                "{} hex {} shown, {bytes} B replies over {:.1} s",
                self.evidence.len() / 2,
                if *query { "queries" } else { "form keys" },
                self.span().as_secs_f64()
            ),
            Rule::Checkins {
                mean,
                cv,
                size,
                bytes,
            } => format!(
                "{} POSTs declare {size} B, {bytes} B replies, {mean:.2} s gap, {:.1}% CV",
                if self.evidence.len() == SHORT_RUN * 2 {
                    "Last 3"
                } else {
                    "6"
                },
                cv * 100.0
            ),
            Rule::TlsCheckins { mean, cv, bytes } => format!(
                "{RECONNECTS} × {bytes} B TLS replies, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::DirectPolling { status, mean, cv } => format!(
                "{SHORT_RUN} HTTP {status} replies, {} B TCP payload each, {mean:.2} s gap, {:.1}% CV",
                self.evidence[1].packet.payload_len,
                cv * 100.0
            ),
            Rule::Reconnect {
                mean,
                cv,
                sent,
                received,
            } => format!(
                "{RECONNECTS} × {sent} B → {received} B, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::RatFraming => {
                "Matching markers and valid length fields in both directions".into()
            }
            Rule::BinaryChannel => format!(
                "Two length-prefixed requests and replies in {:.2} s",
                self.span().as_secs_f64()
            ),
            Rule::BinaryHtml => format!(
                "{POSTS} POSTs with binary-looking HTTP 200 replies in {:.2} s",
                self.span().as_secs_f64()
            ),
            Rule::BinaryHtmlPolling { mean, cv, paired } => format!(
                "{SHORT_RUN} {}, {mean:.2} s mean interval, {:.1}% CV",
                if *paired { "POST pairs" } else { "POSTs" },
                cv * 100.0
            ),
            Rule::RedirectPolling { mean, cv } => format!(
                "{POSTS} POST → redirect → TLS rounds, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::FileRedirect { extension } => format!(
                ".{extension} target, matching ClientHello after {:.2} s",
                (self.evidence[2].packet.time - self.evidence[1].packet.time).as_secs_f64()
            ),
            Rule::AccountRedirect => format!(
                "Same IP, matching TLS name {:.2} s after the redirect",
                (self.evidence[2].packet.time - self.evidence[1].packet.time).as_secs_f64()
            ),
            Rule::MalformedForm => {
                "Comma before boundary, matching body delimiters, no user agent".into()
            }
            Rule::MiningJob => format!(
                "JSON-RPC login and matching job reply {:.3} s apart",
                self.span().as_secs_f64()
            ),
            Rule::TlsPolling { mean, cv } => format!(
                "{TLS_STARTS} ClientHellos, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::TlsRotation => format!(
                "{TLS_PEERS} destination IPs in {:.1} s",
                self.span().as_secs_f64()
            ),
            Rule::HttpCycle { peers, period } | Rule::TlsCycle { peers, period } => {
                format!("{CYCLES} rounds of {peers} services, {period:.2} s mean round interval")
            }
            Rule::ChangingSni => format!(
                "{} distinct names in {:.2} s, matching lengths excluding SNI",
                self.evidence.len(),
                self.span().as_secs_f64()
            ),
            Rule::TlsBurst => format!(
                "{TLS_BURST} ClientHellos on TCP/{} in {:.2} s",
                self.first().dst.port(),
                self.span().as_secs_f64()
            ),
            Rule::TlsDoubleGap { median, long } => {
                format!("{TLS_STARTS} ClientHellos, {median:.2} s median, one {long:.2} s gap")
            }
            Rule::TlsRounds { mean, cv } => format!(
                "{TLS_ROUNDS} TLS bursts, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::TlsRecordPolling { mean, cv } => format!(
                "{TLS_STARTS} × {} B records, {mean:.2} s mean gap, {:.1}% CV",
                self.evidence[1].packet.payload_len,
                cv * 100.0
            ),
            Rule::TlsRecordBursts { bytes } => format!(
                "3 bursts in {:.1} s with {bytes} B client records",
                self.span().as_secs_f64()
            ),
            Rule::PairedUploads { prior, size } => {
                format!("POSTs to both hosts declare {prior} B then {size} B")
            }
            Rule::RepeatedUpload { size } => format!(
                "{UPLOAD_PEERS} POSTs declaring {size} B each in {:.1} s",
                self.span().as_secs_f64()
            ),
            Rule::PeThenPost | Rule::ZipThenPost => format!(
                "POST with reply, {:.2} s from download response to POST",
                (self.evidence[2].packet.time - self.evidence[1].packet.time).as_secs_f64()
            ),
            Rule::PeThenTls { mean, cv } => format!(
                "{SHORT_RUN} × {} B, {mean:.2} s mean gap, {:.1}% CV",
                self.evidence[2].packet.payload_len,
                cv * 100.0
            ),
            Rule::OnionGateway => format!(
                "Two ClientHellos from distinct ports, {:.2} s apart",
                self.span().as_secs_f64()
            ),
            Rule::IpLookupThenContact { .. } => format!(
                "Different peer {:.2} s after an HTTP IP check",
                (self.evidence[2].packet.time - self.evidence[1].packet.time).as_secs_f64()
            ),
            Rule::PostSequence { .. } => format!(
                "{POSTS} POSTs with replies on separate ports in {:.1} s",
                self.span().as_secs_f64()
            ),
            Rule::RemoteAccess => format!(
                "Two POSTs and HTTP 200 replies in {:.2} s",
                self.span().as_secs_f64()
            ),
            Rule::BinaryRotation { size } => {
                format!("Three 2xx replies, last two POSTs declare {size} B on different IPs")
            }
            Rule::RejectedPolling { status, mean, cv } => format!(
                "{} HTTP {status} replies, {mean:.2} s mean request gap, {:.1}% CV",
                self.evidence.len() / 2,
                cv * 100.0
            ),
            Rule::RetryPolling { status, mean, cv } => format!(
                "5 HTTP {status} replies, last 3 mean gap {mean:.2} s, {:.1}% CV",
                cv * 100.0
            ),
            Rule::HttpPolling { mean, cv } => format!(
                "{STARTS} requests to one service, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::PePolling { mean, cv } => format!(
                "{STARTS} distinct GET names with PE replies, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::PostPolling { mean, cv, size } | Rule::LookupPolling { mean, cv, size } => {
                format!(
                    "{SHORT_RUN} × {size} B declared, {mean:.2} s mean gap, {:.1}% CV",
                    cv * 100.0
                )
            }
            Rule::PeThenRounds { mean, cv } => format!(
                "{PE_ROUNDS} TLS bursts, {mean:.2} s mean gap, {:.1}% CV",
                cv * 100.0
            ),
            Rule::ArchiveChain => format!(
                "Second HTTP host, {:.2} s between response headers",
                (self.evidence[3].packet.time - self.evidence[1].packet.time).as_secs_f64()
            ),
            Rule::PostRotation { size } => format!(
                "{POST_PEERS} × {size} B declared, all 2xx replies, {:.2} s total",
                self.span().as_secs_f64()
            ),
            Rule::PostBurst { size } => format!(
                "{BURST_POSTS} × {size} B declared in {:.2} s, all 2xx replies",
                self.span().as_secs_f64()
            ),
            Rule::MailFanout | Rule::TcpFanout => format!(
                "{} IPs in {:.2} s, matching SYN-ACKs {}",
                self.evidence.len(),
                self.span().as_secs_f64(),
                self.evidence.iter().filter(|e| e.reply.is_some()).count()
            ),
            Rule::Sweep => format!(
                "{PORTS} distinct TCP ports in {:.3} s",
                self.span().as_secs_f64()
            ),
            Rule::Download {
                host, name, size, ..
            } => {
                let size = size
                    .map(|n| format!(" · {n} B declared"))
                    .unwrap_or_default();
                format!("{host} /{name}{size}")
            }
            Rule::DownloadChain | Rule::ScriptThenPe => format!(
                "Two HTTP transfers, {:.2} s from first request to PE response",
                self.span().as_secs_f64()
            ),
            Rule::PeThenUdp { hosts, delay, .. } => format!(
                "UDP to {hosts} IPs starting {:.2} s after the PE response",
                delay.as_secs_f64()
            ),
            Rule::Fanout {
                hosts,
                bursts,
                packets,
            } => format!(
                "{packets} datagrams · {bursts} bursts · peak {hosts} IPs in {FANOUT_SECS} s"
            ),
            Rule::DirectPost { name, .. } => format!(
                "{POSTS} POSTs to /{name} in {:.1} s",
                self.span().as_secs_f64()
            ),
            Rule::NameFailures => format!(
                "{FAILURES} distinct NXDOMAIN names in {:.2} s",
                self.span().as_secs_f64()
            ),
        }
    }

    fn gap_before_last_exchange(&self) -> f64 {
        let end = self.evidence.len();
        (self.evidence[end - 2].packet.time - self.evidence[end - 3].packet.time).as_secs_f64()
    }

    pub fn threshold(&self) -> String {
        match self.rule {
            Rule::Anomaly {
                distance, cutoff, ..
            } => {
                format!("5-NN distance {distance:.4} · learned cutoff {cutoff:.4}")
            }
            Rule::Watchlist { .. } => {
                "Exact IP endpoint, DNS question, HTTP host or TLS name".into()
            }
            Rule::Beacon { .. } => format!(
                "{STARTS} starts with replies, mean ≥ {MIN_MEAN} s, CV ≤ {:.0}%",
                MAX_CV * 100.0
            ),
            Rule::RdpReconnects { .. } => format!(
                "RDP request and confirm within {} s, mean ≥ {MIN_MEAN} s, CV ≤ {:.0}%",
                TURNAROUND.as_secs(),
                MAX_CV * 100.0
            ),
            Rule::Unanswered { .. } => {
                format!(
                    "{UNANSWERED} source ports to one TCP port, gaps of {}–{} s",
                    RETRY_GAP.start().as_secs(),
                    RETRY_GAP.end().as_secs()
                )
            }
            Rule::Heartbeat { .. } | Rule::Reconnect { .. } => format!(
                "Mean ≥ {MIN_MEAN} s, CV ≤ {:.0}%, replies within {} s",
                MAX_CV * 100.0,
                TURNAROUND.as_secs()
            ),
            Rule::TlsHeartbeat { .. } => format!(
                "No SNI, reverse record, period ≥ {} s, drift ≤ {} ms",
                TLS_INTERVAL.as_secs(),
                TLS_DRIFT.as_millis()
            ),
            Rule::SmbBurst => format!(
                "{SMB_STARTS} client ports, ≥ 2 starts each to ≥ {SMB_PEERS} IPs in {} s",
                SWEEP_WINDOW.as_secs()
            ),
            Rule::BinaryFanout | Rule::FormFanout => {
                let kind = if matches!(self.rule, Rule::FormFanout) {
                    "Form"
                } else {
                    "Octet-stream"
                };
                format!(
                    "{kind} POSTs, same basename, {POST_FANOUT_HOSTS} distinct sites in {POST_BURST_SECS} s"
                )
            }
            Rule::BinaryGets => {
                format!("Same client, service, host and basename within {BURST_SECS} s")
            }
            Rule::FakeWarning => "GET and HTTP 200 HTML matching a scareware message".into(),
            Rule::FontPrompt => "Font pack, update, download and EXE in a web prompt".into(),
            Rule::FlashPair => format!(
                "Same site, valid SWF prefixes, response gap ≤ {} s",
                TURNAROUND.as_secs()
            ),
            Rule::PeCallbackPorts => format!(
                "PE ≤ {CHAIN_SECS} s earlier, {CALLBACK_PORTS} ports > 1023 on another IP in {BURST_SECS} s"
            ),
            Rule::PeTlsCallback => format!(
                "Three IPs in {CHAIN_SECS} s, no SNI, two TLS replies within {} s each",
                TURNAROUND.as_secs()
            ),
            Rule::PeHttpCallback => format!(
                "3 IPs in {CHAIN_SECS} s, POST ≤ {LOOKUP_SECS} s after IP check, 200 reply ≤ {SESSION_SECS} s"
            ),
            Rule::PeBinaryPosts { .. } => format!(
                "IP POSTs on new ports, replies ≥ {} KiB within {CALLBACK_SECS} s of PE",
                LARGE_TEXT / 1024
            ),
            Rule::ContactForm => "Complete URL-encoded POST with all three field types".into(),
            Rule::DeviceProfile => {
                "OS with a MAC address, host name or Windows PC name and bitness".into()
            }
            Rule::PeTlsCheckins { .. } => format!(
                "PE within {CORRELATION_SECS} s, no SNI, equal replies, mean ≥ {MIN_TLS_GAP} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::RotatingTlsCheckins { .. } => format!(
                "Equal ClientHello lengths, no SNI, mean ≥ {MIN_TLS_GAP} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::DirectScript => {
                "GET .js, Host matches peer IP, HTTP 200 with a script type".into()
            }
            Rule::DocumentRedirect => {
                format!("PDF name ≥ 16 digits, cross-host redirect and TLS ≤ {SESSION_SECS} s")
            }
            Rule::PeThenIrc => format!(
                "PE within {CHAIN_SECS} s, USER → 001 → JOIN on one socket in ≤ {SESSION_SECS} s"
            ),
            Rule::UploadCallback { .. } => format!(
                "PE or Windows MIME ≤ {CHAIN_SECS} s earlier, varied GETs and POST ≤ {BURST_SECS} s"
            ),
            Rule::DownloadCallback => {
                format!("3 IPs, same POST service and basename, HTTP 200 within {CHAIN_SECS} s")
            }
            Rule::BinaryCallback => format!(
                "Binary HTML, ≥ {} KiB from another site, POST back within {CHAIN_SECS} s",
                UNTYPED_BYTES / 1024
            ),
            Rule::StagedReplies { .. } => format!(
                "3 form POSTs to one IP in {ROTATION_SECS} s, last reply ≥ 4 KiB and ≥ 4× prior"
            ),
            Rule::PageRedirect => format!(
                "HTML ≤ 512 B, refresh or script, matching GET or SNI within {SESSION_SECS} s"
            ),
            Rule::KeyReply => {
                format!("PEM markers, same IP and basename, new port within {CHAIN_SECS} s")
            }
            Rule::LookupTlsCheckins { .. } => format!(
                "IP lookup → no SNI, equal sizes both ways, mean ≥ {LOOKUP_GAP} s, CV ≤ {:.0}%",
                LOOKUP_CV * 100.0
            ),
            Rule::ContactAfterDownload { .. } => {
                format!("Binary prefix, Host-only GET to a different site within {CHAIN_SECS} s")
            }
            Rule::Checkins { .. } if self.evidence.len() == SHORT_RUN * 2 => format!(
                "Larger first exchange, 4 ports, mean ≥ {MIN_POST_PERIOD} s, CV ≤ {:.0}%",
                CHECKIN_CV * 100.0
            ),
            Rule::Checkins { .. } => format!(
                "6 ports, equal POST and reply sizes, mean ≥ {MIN_POST_PERIOD} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::HttpCycle { .. } => format!(
                "Same query length, no user agent, ≥ {MIN_POST_PERIOD} s rounds (±{:.0}%)",
                MAX_CV * 100.0
            ),
            Rule::HexCheckins { .. } => format!(
                "{HEX_EXCHANGES} ports, equal reply sizes, varying hex lengths or {HEX_EXCHANGES} IPs in {BURST_SECS}–{CORRELATION_SECS} s"
            ),
            Rule::TlsCheckins { .. } => format!(
                "No SNI, {RECONNECTS} ports, replies ≤ {} s, mean ≥ {MIN_TLS_GAP} s, CV ≤ {:.0}%",
                TURNAROUND.as_secs(),
                SHORT_CV * 100.0
            ),
            Rule::DirectPolling { .. } => format!(
                "Direct IP, {SHORT_RUN} ports, replies ≤ {} s, mean ≥ {MIN_POST_PERIOD} s, CV ≤ {:.0}%",
                TURNAROUND.as_secs(),
                SHORT_CV * 100.0
            ),
            Rule::TlsPolling { .. } => format!(
                "{TLS_STARTS} client ports, same service, mean ≥ {MIN_MEAN} s, CV ≤ {:.0}%",
                MAX_CV * 100.0
            ),
            Rule::RatFraming => "Two length-prefixed messages with the PCRat sample marker".into(),
            Rule::BinaryChannel => format!(
                "00 FF framing, contiguous sequences, replies within {} s",
                TURNAROUND.as_secs()
            ),
            Rule::BinaryHtml => {
                format!("{POSTS} ports, same host and basename, HTML mismatch within {POST_SECS} s")
            }
            Rule::BinaryHtmlPolling { paired, .. } => format!(
                "HTML mismatch, {}mean ≥ {MIN_POST_PERIOD} s, CV ≤ {:.0}%",
                if paired {
                    format!("pairs ≤ {} s, ", TURNAROUND.as_secs())
                } else {
                    String::new()
                },
                if paired { MAX_CV } else { SHORT_CV } * 100.0
            ),
            Rule::RedirectPolling { .. } => format!(
                "IP POST, TLS ≤ {} s after redirect, mean ≥ {MIN_POST_PERIOD} s, CV ≤ {:.0}%",
                TURNAROUND.as_secs(),
                SHORT_CV * 100.0
            ),
            Rule::FileRedirect { .. } => {
                format!("HTTPS file redirect, matching TLS host and port within {SESSION_SECS} s")
            }
            Rule::AccountRedirect => {
                format!("Adds ≥ 4 labels, ≥ 2 account-related terms, TLS within {SESSION_SECS} s")
            }
            Rule::MalformedForm => {
                "Numeric Host matches peer, complete multipart body and reply".into()
            }
            Rule::MiningJob => "Matching RPC ID, OK status, job ID, blob and target".into(),
            Rule::TlsRotation => {
                format!("{TLS_PEERS} IPs in {TLS_SECS} s, gaps ≥ 5 s, ≥ 2 peers on ports > 1023")
            }
            Rule::TlsCycle { .. } => format!(
                "No SNI, same order, one high port, interval ≥ {MIN_TLS_GAP} s (±{:.0}%)",
                MAX_CV * 100.0
            ),
            Rule::ChangingSni if self.evidence.len() == STARTS => {
                format!("{STARTS} distinct base32-like labels and IPs within {BURST_SECS} s")
            }
            Rule::ChangingSni => format!(
                "{TLS_PEERS} distinct base32-like labels and IPs, high port, ≤ {BURST_SECS} s"
            ),
            Rule::TlsBurst => {
                format!("{TLS_BURST} client ports in {BURST_SECS} s, gaps ≥ 1 s, TCP port > 1023")
            }
            Rule::TlsDoubleGap { .. } => format!(
                "Median ≥ {MIN_TLS_PERIOD} s, four gaps near 1× and one near 2× (±{:.0}%)",
                GAP_TOLERANCE * 100.0
            ),
            Rule::TlsRounds { .. } => format!(
                "Same SNI, ≥ 2 ports in {MAX_ROUND_SECS} s, gaps ≥ {MIN_TLS_GAP} s, CV ≤ {:.0}%",
                MAX_CV * 100.0
            ),
            Rule::TlsRecordPolling { .. } => format!(
                "One SNI, {TLS_STARTS} ports, mean ≥ {MIN_TLS_GAP} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::TlsRecordBursts { .. } => {
                format!("Same SNI and record size, 2 ports per burst, gaps ≥ {MIN_TLS_GAP} s")
            }
            Rule::PairedUploads { .. } => format!(
                "Two sizes ≥ {} KiB, each pair within {SESSION_SECS} s",
                LARGE_POST / 1024
            ),
            Rule::RepeatedUpload { .. } => format!(
                "Same basename and length ≥ {} KiB within {POST_SECS} s",
                LARGE_POST / 1024
            ),
            Rule::PeThenPost | Rule::ZipThenPost => {
                format!("Same client, different IP, POST and reply within {CHAIN_SECS} s")
            }
            Rule::PeThenTls { .. } => format!(
                "Within {CORRELATION_SECS} s of PE, {SHORT_RUN} ports, mean ≥ {MIN_TLS_GAP} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::OnionGateway => {
                "Same SNI with a 16 or 56 character ID before .onion.<suffix>".into()
            }
            Rule::IpLookupThenContact { .. } => {
                format!("Same client, different destination IP within {LOOKUP_SECS} s")
            }
            Rule::PostSequence { binary } => {
                let qualifier = if binary {
                    "octet-stream"
                } else {
                    "4xx replies"
                };
                format!("{POSTS} POSTs, same host and basename, {qualifier} in {POST_SECS} s")
            }
            Rule::RemoteAccess => format!(
                "NetSupport user agent, form data both ways on one socket in {SESSION_SECS} s"
            ),
            Rule::BinaryRotation { .. } => {
                format!("Same host, port and basename, 3 binary POSTs within {POST_SECS} s")
            }
            Rule::RejectedPolling { .. } if self.evidence.len() == 10 => format!(
                "Same sizes and error, 5 ports, mean ≥ {MIN_POST_PERIOD} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::RejectedPolling { .. } => format!(
                "Binary or IP host, same error, mean ≥ {MIN_POST_PERIOD} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::RetryPolling { .. } => format!(
                "2 then 3 matching POST sizes, mean ≥ {MIN_POST_PERIOD} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::HttpPolling { .. } => format!(
                "Same method, host and basename, mean ≥ {MIN_MEAN} s, CV ≤ {:.0}%",
                MAX_CV * 100.0
            ),
            Rule::PePolling { .. } => format!(
                "One IP-literal host, {STARTS} PE responses, mean ≥ {MIN_MEAN} s, CV ≤ {:.0}%",
                MAX_CV * 100.0
            ),
            Rule::PostPolling { .. } => format!(
                "Octet-stream or IP host, mean ≥ {MIN_POST_PERIOD} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::LookupPolling { .. } => format!(
                "POST ≤ {LOOKUP_SECS} s after lookup, {SHORT_RUN} ports, mean ≥ {MIN_POST_PERIOD} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::PeThenRounds { .. } => format!(
                "One SNI within {CORRELATION_SECS} s of PE, mean ≥ {MIN_TLS_GAP} s, CV ≤ {:.0}%",
                SHORT_CV * 100.0
            ),
            Rule::ArchiveChain => format!(
                "ZIP or 7z then ≥ {} KiB with no MIME type within {CHAIN_SECS} s",
                UNTYPED_BYTES / 1024
            ),
            Rule::PostRotation { .. } => format!(
                "Same basename and size, {POST_PEERS} IPs, sequential POSTs in {ROTATION_SECS} s"
            ),
            Rule::PostBurst { .. } => {
                format!("Same target, ≥ 1 KiB, ≥ 3 source ports in {POST_BURST_SECS} s")
            }
            Rule::MailFanout => format!(
                "{MAIL_HOSTS} destination IPs on TCP/465 or 587 within {} s",
                MAIL_WINDOW.as_secs()
            ),
            Rule::TcpFanout => format!(
                "{TCP_HOSTS} IPs on one port in {} s, ≤ {MAX_REPLIES} SYN-ACKs",
                TCP_WINDOW.as_secs()
            ),
            Rule::Sweep => format!(
                "{PORTS} ports on one host within {} s",
                SWEEP_WINDOW.as_secs()
            ),
            Rule::Download { kind, .. } => match kind {
                FileKind::WindowsPe => {
                    "HTTP 2xx body starts with MZ and a valid PE signature offset"
                }
                FileKind::ImageMismatch => "Image MIME type conflicts with MZ and PE signatures",
                FileKind::BinaryText => {
                    return format!(
                        "text/plain ≥ {} KiB declared, ≥ 8 control bytes in first 128 B",
                        LARGE_TEXT / 1024
                    );
                }
                FileKind::EncodedPe => {
                    "Decoded HTTP prefix contains MZ and PE at the declared offset"
                }
                FileKind::ArchiveMismatch => {
                    "ZIP or 7z header conflicts with text/plain or application/log"
                }
                FileKind::MissingZipHeader => {
                    "HTTP 200, .zip and ZIP MIME, binary prefix without PK magic"
                }
                FileKind::Script => "HTTP 2xx with a script attachment filename",
                FileKind::ZippedProgram => {
                    "First ZIP header names an executable, contents unverified"
                }
                FileKind::ZippedScript => "First ZIP header names a script, contents unverified",
                FileKind::Office => "HTTP 2xx with an Office filename or document MIME type",
                FileKind::Program => "HTTP 2xx with an executable filename, contents unverified",
                FileKind::ProgramMime => {
                    "HTTP 2xx with application/x-msdownload, contents unverified"
                }
            }
            .into(),
            Rule::DownloadChain => {
                format!("Script or document then PE for the same client within {CHAIN_SECS} s")
            }
            Rule::ScriptThenPe => {
                format!("Script filename then PE signature on one host within {CHAIN_SECS} s")
            }
            Rule::PeThenUdp { .. } => format!(
                "Within {CHAIN_SECS} s of PE, ≥ {FANOUT_HOSTS} IPs in {FANOUT_SECS} s on one UDP port"
            ),
            Rule::Fanout { .. } => {
                format!("≥ {FANOUT_HOSTS} distinct IPs on one UDP port within {FANOUT_SECS} s")
            }
            Rule::DirectPost { .. } => {
                format!("{POSTS} POSTs to numeric hosts, same client and basename in {POST_SECS} s")
            }
            Rule::NameFailures => {
                format!("{FAILURES} different names failed for one client within {DNS_SECS} s")
            }
        }
    }

    pub fn guidance(&self) -> &'static str {
        match self.rule {
            Rule::Anomaly {
                feature: "IP fragments",
                ..
            } => "Check path MTU, large datagrams and possible flooding.",
            Rule::Anomaly {
                feature: "ICMP packets",
                ..
            } => "Compare with diagnostics, path errors and possible flooding.",
            Rule::Anomaly {
                feature: "IRC messages",
                ..
            } => "Check for approved chat clients and activity after the join.",
            Rule::Anomaly {
                title: "ML · Possible scan activity",
                ..
            } => "Check for inventory jobs or probes across hosts and ports.",
            Rule::Anomaly {
                title: "ML · Unusual TCP retries",
                ..
            } => "Check resets, outages and the process retrying the connection.",
            Rule::Anomaly {
                title: "ML · Unusual traffic burst",
                ..
            } => "Check the peak rate, destinations and possible flooding.",
            Rule::Anomaly {
                title: "ML · Unusual data transfer" | "ML · Unusual upload volume",
                ..
            } => "Check transfer direction, backups and unexpected uploads.",
            Rule::Anomaly {
                feature:
                    "start regularity %"
                    | "equal-size regularity %"
                    | "UDP send regularity %"
                    | "paired regularity %"
                    | "UDP exchange regularity %",
                ..
            } => "Check for scheduled tasks, polling services and updates.",
            Rule::Anomaly {
                feature: "SYNs carrying data",
                ..
            } => "Check for a flood, retries or legitimate TCP Fast Open.",
            Rule::Anomaly {
                feature: "NXDOMAINs" | "DNS queries" | "max DNS label" | "distinct DNS names",
                ..
            } => "Check the names, resolver health and requesting process.",
            Rule::Anomaly {
                feature: "binary HTTP segments",
                ..
            } => "Check the file type, source and download history.",
            Rule::Anomaly { .. } => "Verify the process and compare with expected activity.",
            Rule::Watchlist { .. } => {
                "Check the indicator's source, date and shared hosting context."
            }
            Rule::Beacon { .. }
            | Rule::Checkins { .. }
            | Rule::HttpPolling { .. }
            | Rule::PostPolling { .. }
            | Rule::LookupPolling { .. }
            | Rule::Heartbeat { .. }
            | Rule::Reconnect { .. } => {
                "Check the source process for scheduled health checks or updates."
            }
            Rule::Unanswered { .. } => "Check resets, outages and visibility of return traffic.",
            Rule::RdpReconnects { .. } => {
                "Check authorized access and failed logins on the RDP server."
            }
            Rule::PePolling { .. } => "Check the requesting process and approved software updates.",
            Rule::SmbBurst => "Check SMB logs for lateral movement or approved administration.",
            Rule::BinaryFanout => "Check proxy logs and the process sending these uploads.",
            Rule::FormFanout => "Review sign-in logs and check for authorized automation.",
            Rule::TlsHeartbeat { .. }
            | Rule::PeTlsCallback
            | Rule::TlsCheckins { .. }
            | Rule::LookupTlsCheckins { .. } => {
                "Check keepalives and VPNs. Encrypted content is unknown."
            }
            Rule::FakeWarning => "Check browser history and any calls to unofficial support.",
            Rule::FontPrompt => "Check browser downloads. The prompt alone cannot prove a click.",
            Rule::FlashPair => "Check for legacy sites. A transfer cannot establish exploitation.",
            Rule::PeThenIrc => "Check which process joined IRC and whether its use was approved.",
            Rule::PeCallbackPorts => {
                "Check the owning process. SYN-ACKs alone cannot prove execution."
            }
            Rule::PeHttpCallback => "Check if the downloaded program made both HTTP requests.",
            Rule::PeBinaryPosts { .. } => {
                "Check the client process and reply bodies regardless of status."
            }
            Rule::ContactForm => "Check the form destination. Treat the capture as sensitive.",
            Rule::DeviceProfile => {
                "Check for approved inventory software. Keep query values private."
            }
            Rule::DirectScript => "Check whether the referring site normally loads this script.",
            Rule::DocumentRedirect => "Verify the destination. A redirect can be legitimate.",
            Rule::UploadCallback { .. } => {
                "Check for installer telemetry and verify execution on the client."
            }
            Rule::DownloadCallback | Rule::BinaryCallback => {
                "Check which process fetched the file and sent the POSTs."
            }
            Rule::StagedReplies { .. } => {
                "Check the client process and any approved binary update service."
            }
            Rule::PageRedirect => {
                "Check the landing site. Advertising and sign-in flows can do this."
            }
            Rule::KeyReply => "Verify the client and key service. Key contents are unverified.",
            Rule::Download {
                kind: FileKind::BinaryText | FileKind::MissingZipHeader,
                ..
            } => "Check encoding and file type. The content may be mislabeled.",
            Rule::ContactAfterDownload { .. } => {
                "Check the client process. A GET alone cannot prove execution."
            }
            Rule::HttpCycle { .. } => {
                "Verify the process and check for authorized multi-site probes."
            }
            Rule::HexCheckins { .. } => {
                "Check the client process for analytics or telemetry uploads."
            }
            Rule::DirectPolling { status: 200, .. } => {
                "Verify the client process and any scheduled API polling."
            }
            Rule::DirectPolling { .. } => "Check server failures and automatic retry settings.",
            Rule::RatFraming | Rule::BinaryChannel => {
                "Verify the protocol and owning process before attribution."
            }
            Rule::BinaryHtml | Rule::BinaryHtmlPolling { .. } | Rule::BinaryGets => {
                "Check for mislabelled API data or undeclared compression."
            }
            Rule::RedirectPolling { .. } => {
                "Compare redirect targets, TLS names and scheduled agents."
            }
            Rule::FileRedirect { .. } => {
                "Check download logs. TLS alone cannot confirm a transfer."
            }
            Rule::AccountRedirect => "Check the parent domain and whether this login is expected.",
            Rule::MalformedForm => {
                "Check the client process for custom tools or a broken uploader."
            }
            Rule::MiningJob => "Verify mining authorization and the process on the client.",
            Rule::OnionGateway => "Check user intent. A hostname cannot prove access to Tor.",
            Rule::TlsRotation
            | Rule::RotatingTlsCheckins { .. }
            | Rule::TlsCycle { .. }
            | Rule::TlsPolling { .. }
            | Rule::TlsBurst
            | Rule::TlsDoubleGap { .. } => {
                "Check for legacy clients, VPNs and approved IP-based services."
            }
            Rule::TlsRounds { .. }
            | Rule::TlsRecordBursts { .. }
            | Rule::TlsRecordPolling { .. } => {
                "Check for scheduled syncs and browser background traffic."
            }
            Rule::ChangingSni => {
                "Check VPN or proxy use. The names alone do not identify a network."
            }
            Rule::RepeatedUpload { .. } | Rule::PairedUploads { .. } => {
                "Check sync tools. Declared sizes cannot prove data loss."
            }
            Rule::PeThenPost | Rule::ZipThenPost => {
                "Check the process and reply status. Execution is unconfirmed."
            }
            Rule::PeThenTls { .. } | Rule::PeTlsCheckins { .. } | Rule::PeThenRounds { .. } => {
                "Check if the downloaded program ran and opened these sockets."
            }
            Rule::ArchiveChain => "Verify both files and the process that requested them.",
            Rule::IpLookupThenContact { .. } => "Check whether one process made both connections.",
            Rule::PostSequence { .. } => "Check the caller, API retries and HTTP response codes.",
            Rule::RemoteAccess => "Verify the operator and whether remote support was authorized.",
            Rule::RejectedPolling { .. } | Rule::RetryPolling { .. } => {
                "Check client retry settings. These requests received errors."
            }
            Rule::PostRotation { .. } | Rule::BinaryRotation { .. } => {
                "Compare DNS answers and check for load balancing or failover."
            }
            Rule::PostBurst { .. } => {
                "Check sync tools and telemetry. Sizes do not identify content."
            }
            Rule::MailFanout => "Check mail logs and relay roles. SYNs cannot prove delivery.",
            Rule::TcpFanout => "Check authorized scans, outages and return-path visibility.",
            Rule::Sweep => "Check the source against authorized inventory and scan schedules.",
            Rule::Download { .. } => {
                "Verify the transfer with endpoint logs. Execution is unconfirmed."
            }
            Rule::DownloadChain => "Prioritize this client. Check process and file creation logs.",
            Rule::ScriptThenPe => "Check script and process logs. A URL cannot prove execution.",
            Rule::PeThenUdp { .. } => "Check process logs to identify the UDP sender.",
            Rule::Fanout { .. } => "Check for authorized discovery or peer-to-peer software.",
            Rule::DirectPost { .. } => {
                "Check the client process and whether these servers are expected."
            }
            Rule::NameFailures => "Check for resolver outages and misconfigured clients.",
        }
    }
}
