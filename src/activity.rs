//! Bounded application metadata. Never store request bodies, cookies or full URLs.
use crate::{
    Packet, Protocol,
    streams::{MAX_BYTES, Segment},
};
use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use dns_parser::{RData, ResponseCode};
use flate2::bufread::GzDecoder;
use std::{
    collections::HashMap,
    io::{self, Read},
    net::{IpAddr, SocketAddr},
};
use tls_parser::TlsExtension;

pub(crate) const REDACTED: &str = "[long-identifier]";
const HTML_LIMIT: usize = 256 * 1024;
const SMALL_HTML: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    WindowsPe,
    ImageMismatch,
    EncodedPe,
    ArchiveMismatch,
    MissingZipHeader,
    BinaryText,
    Script,
    ZippedScript,
    ZippedProgram,
    Office,
    Program,
    ProgramMime,
}

impl FileKind {
    pub(crate) fn pe(mime: &str) -> Self {
        if mime
            .get(..6)
            .is_some_and(|s| s.eq_ignore_ascii_case("image/"))
        {
            Self::ImageMismatch
        } else {
            Self::WindowsPe
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::WindowsPe => "Windows PE over HTTP",
            Self::ImageMismatch => "Windows PE served as an image",
            Self::EncodedPe => "Encoded Windows PE over HTTP",
            Self::ArchiveMismatch => "Archive served as plain text or a log",
            Self::MissingZipHeader => "ZIP download missing its expected header",
            Self::BinaryText => "Large binary-looking download labeled as plain text",
            Self::Script => "Script attachment over HTTP",
            Self::ZippedProgram => "Executable filename inside an HTTP ZIP download",
            Self::ZippedScript => "Script filename inside an HTTP ZIP download",
            Self::Office => "Office document over HTTP",
            Self::Program => "Executable filename over HTTP",
            Self::ProgramMime => "Declared Windows download over HTTP",
        }
    }
}

#[derive(Debug)]
pub struct HttpsRedirect {
    pub host: String,
    pub port: u16,
    pub extension: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub enum HexField {
    Query(usize),
    FormKey(usize),
}

#[derive(Debug)]
pub enum Message {
    Request {
        method: String,
        host: String,
        name: String,
        binary: bool,
        untyped_binary: bool,
        referred_script: bool,
        form: bool,
        contact_form: bool,
        device_profile: bool,
        netsupport: bool,
        malformed_form: bool,
        multipart: bool,
        query_len: Option<usize>,
        query_without_agent: Option<usize>,
        hex_field: Option<HexField>,
        host_only: bool,
        size: Option<u64>,
    },
    Response {
        status: u16,
        name: String,
        attachment: bool,
        mime: String,
        size: Option<u64>,
        pe: bool,
        pe_encoding: Option<&'static str>,
        zipped_script: bool,
        zipped_program: bool,
        ip_only: bool,
        binary_html: bool,
        gzip: bool,
        fake_warning: bool,
        font_prompt: bool,
        public_key_envelope: bool,
        opaque_download: bool,
        created: bool,
        small_html: Option<usize>,
        body_end: Option<u64>,
        archive_mismatch: bool,
        missing_zip_header: bool,
        flash_version: Option<u8>,
        https_redirect: Option<HttpsRedirect>,
        page_redirect: Option<(String, bool)>,
    },
    WarningText {
        header: u64,
    },
    FontPrompt {
        header: u64,
    },
    ContactFormBody {
        header: u64,
    },
    BinaryPrefix {
        header: u64,
    },
    FilePrefix {
        header: u64,
        kind: FileKind,
    },
    Dns {
        name: String,
        result: String,
        failed: bool,
    },
    Tls(String),
    TlsNoSni,
    IrcUser,
    IrcWelcome,
    IrcJoin,
}

#[derive(Debug)]
pub struct Activity {
    pub packet: Packet,
    pub message: Message,
}

impl Message {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Request { .. }
            | Self::Response { .. }
            | Self::FilePrefix { .. }
            | Self::BinaryPrefix { .. }
            | Self::ContactFormBody { .. }
            | Self::FontPrompt { .. }
            | Self::WarningText { .. } => "HTTP",
            Self::Dns { .. } => "DNS",
            Self::Tls(_) | Self::TlsNoSni => "TLS",
            Self::IrcUser | Self::IrcWelcome | Self::IrcJoin => "IRC",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::ContactFormBody { header } => {
                format!("Contact fields in cleartext · POST headers #{header}")
            }
            Self::WarningText { header } => {
                format!("Infection warning · response headers #{header}")
            }
            Self::FontPrompt { header } => {
                format!("Font update and EXE download prompt · response headers #{header}")
            }
            Self::BinaryPrefix { header } => {
                format!("Binary-looking prefix · response headers #{header}")
            }
            Self::FilePrefix { header, kind } => {
                let signature = match kind {
                    FileKind::ZippedProgram => "First ZIP entry has an executable filename",
                    FileKind::ZippedScript => "First ZIP entry has a script filename",
                    _ => "PE signature",
                };
                format!("{signature} · response headers #{header}")
            }
            Self::Request {
                method,
                host,
                name,
                binary,
                untyped_binary,
                referred_script,
                form,
                contact_form,
                device_profile,
                netsupport,
                malformed_form,
                multipart,
                query_len,
                query_without_agent,
                hex_field,
                host_only,
                size,
            } => {
                let encoding = if *binary {
                    " · application/octet-stream"
                } else if *form {
                    " · URL-encoded form"
                } else if *multipart {
                    " · multipart form"
                } else {
                    ""
                };
                let mut detail = format!("{method} {host} /{name}{encoding}");
                if *untyped_binary {
                    detail.push_str(" · binary-looking body, no type");
                }
                if *referred_script {
                    detail.push_str(" · external page referrer");
                }
                if *contact_form {
                    detail.push_str(" · contact fields in cleartext");
                }
                if *device_profile {
                    detail.push_str(" · device and OS details in query");
                }
                if *netsupport {
                    detail.push_str(" · NetSupport Manager user agent");
                }
                if *malformed_form {
                    detail.push_str(" · malformed multipart header");
                }
                match hex_field {
                    Some(HexField::Query(n)) => {
                        detail.push_str(&format!(" · {n} hex digits in query"))
                    }
                    Some(HexField::FormKey(n)) => {
                        detail.push_str(&format!(" · {n}-digit hex field name, no user agent"))
                    }
                    None => {}
                }
                if let Some(len) = query_without_agent {
                    detail.push_str(&format!(" · {len} B query, no user agent"));
                } else if let Some(len) = query_len {
                    detail.push_str(&format!(" · {len} B query"));
                } else if *host_only {
                    detail.push_str(" · Host header only");
                }
                if let Some(bytes) = size {
                    detail.push_str(&format!(" · {bytes} B declared"));
                }
                detail
            }
            Self::Response {
                status,
                name,
                mime,
                size,
                pe,
                pe_encoding,
                zipped_script,
                zipped_program,
                ip_only,
                binary_html,
                gzip,
                fake_warning,
                font_prompt,
                public_key_envelope,
                opaque_download,
                created,
                small_html,
                body_end,
                archive_mismatch,
                missing_zip_header,
                flash_version,
                https_redirect,
                page_redirect,
                ..
            } => {
                let mut detail = status.to_string();
                if *gzip {
                    detail.push_str(" · gzip prefix");
                }
                if *fake_warning {
                    detail.push_str(" · infection warning");
                }
                if *font_prompt {
                    detail.push_str(" · font update and EXE download prompt");
                }
                if *public_key_envelope {
                    detail.push_str(" · PEM public key markers");
                }
                if *archive_mismatch {
                    detail.push_str(" · archive signature");
                }
                if *missing_zip_header {
                    detail.push_str(" · binary prefix without ZIP header");
                }
                if let Some(v) = flash_version {
                    detail.push_str(&format!(" · SWF version {v}"));
                }
                if *opaque_download {
                    detail.push_str(" · binary-looking prefix");
                }
                if *created {
                    detail.push_str(" · Created body");
                }
                if let Some(bytes) = small_html {
                    detail.push_str(&format!(" · {bytes} B body"));
                    if let Some(frame) = body_end {
                        detail.push_str(&format!(" through #{frame}"));
                    }
                }
                if let Some(encoding) = pe_encoding {
                    detail.push_str(&format!(" · {encoding} PE signature"));
                } else if *pe {
                    detail.push_str(" · PE signature");
                }
                if *zipped_script {
                    detail.push_str(" · first ZIP entry has a script filename");
                }
                if *zipped_program {
                    detail.push_str(" · first ZIP entry has an executable filename");
                }
                if *ip_only {
                    detail.push_str(" · IP address check");
                }
                if *binary_html {
                    detail.push_str(" · binary-looking HTML prefix");
                }
                if let Some((host, tls)) = page_redirect {
                    let scheme = if *tls { "HTTPS" } else { "HTTP" };
                    detail.push_str(&format!(" · page redirect to {host} over {scheme}"));
                }
                if let Some(target) = https_redirect {
                    detail.push_str(&format!(
                        " · HTTPS redirect to {}:{}",
                        target.host, target.port
                    ));
                    if let Some(ext) = &target.extension {
                        detail.push_str(&format!(" · .{ext} target"));
                    }
                }
                for field in [mime, name] {
                    if !field.is_empty() {
                        detail.push_str(" · ");
                        detail.push_str(field);
                    }
                }
                if let Some(bytes) = size {
                    detail.push_str(&format!(" · {bytes} B declared"));
                }
                detail
            }
            Self::Dns { name, result, .. } => format!("{name} · {result}"),
            Self::Tls(name) => format!("ClientHello · SNI {name}"),
            Self::TlsNoSni => "ClientHello · no SNI".into(),
            Self::IrcUser => "IRC USER registration".into(),
            Self::IrcWelcome => "IRC 001 welcome".into(),
            Self::IrcJoin => "IRC JOIN channel".into(),
        }
    }
}

#[derive(Default)]
pub(crate) struct Traffic {
    pub activity: Vec<Activity>,
    pub udp: Vec<Packet>,
    pub segments: Vec<Segment>,
    pub segments_limited: bool,
    tcp_messages: usize,
    pending_bodies: HashMap<(SocketAddr, SocketAddr), PendingBody>,
}

struct PendingBody {
    event: usize,
    next: u32,
    check: BodyCheck,
}

enum BodyCheck {
    SmallHtml { bytes: usize, length: Option<usize> },
    ContactForm(usize),
    Prefix(usize),
    PeOffset(usize),
    Html { left: usize, chunk: Option<Chunk> },
}

impl Traffic {
    pub fn reset_stream(&mut self, p: Packet) {
        self.pending_bodies.remove(&(p.src, p.dst));
        self.pending_bodies.remove(&(p.dst, p.src));
    }

    pub fn inspect(&mut self, packet: Packet, data: &[u8]) -> io::Result<()> {
        let mut follow = None;
        let message = match packet.protocol {
            Protocol::Icmp { .. } | Protocol::Fragment => return Ok(()),
            Protocol::Udp => {
                if self.udp.len() >= 500_000 {
                    return Err(io::Error::other("Capture exceeds 500,000 UDP records"));
                }
                self.udp.push(packet);
                if packet.src.port() == 53 || packet.dst.port() == 53 {
                    dns(data)
                } else {
                    None
                }
            }
            Protocol::Tcp(_) => self.continuation(packet, data).or_else(|| {
                if data.is_empty() {
                    return None;
                }
                if data.starts_with(&[22, 3]) {
                    tls(data)
                } else {
                    http(data, &mut follow).or_else(|| irc(data))
                }
            }),
        };
        if let Some(mut message) = message {
            // DNS records already count toward the UDP limit.
            if matches!(packet.protocol, Protocol::Tcp(_)) {
                if self.tcp_messages >= 100_000 {
                    return Err(io::Error::other(
                        "Capture exceeds 100,000 TCP application records",
                    ));
                }
                self.tcp_messages += 1;
            }
            if matches!(packet.protocol, Protocol::Tcp("FIN")) {
                if let Some(BodyCheck::SmallHtml {
                    bytes: n @ 1..,
                    length: None,
                }) = follow
                    && let Message::Response { small_html, .. } = &mut message
                {
                    *small_html = Some(n);
                }
            } else if let Some(check) = follow {
                self.pending_bodies
                    .entry((packet.src, packet.dst))
                    .or_insert(PendingBody {
                        event: self.activity.len(),
                        next: packet.tcp_sequence.wrapping_add(data.len() as u32),
                        check,
                    });
            }
            self.activity.push(Activity { packet, message });
        } else if matches!(packet.protocol, Protocol::Tcp("PSH" | "ACK" | "FIN"))
            && ((1..=MAX_BYTES).contains(&data.len())
                || (data.starts_with(&[23, 3]) && data.len() <= 1024))
            && !matches!(data, [20..=22, 3, 0..=4, _, _, ..])
        {
            if self.segments.len() >= 500_000 {
                self.segments_limited = true;
            } else {
                self.segments.push(Segment::new(packet, data));
            }
        }
        Ok(())
    }

    // Track offsets only. A gap ends the check instead of joining unrelated bytes.
    fn continuation(&mut self, p: Packet, data: &[u8]) -> Option<Message> {
        let seq = p.tcp_sequence;
        let key = (p.src, p.dst);
        let pending = self.pending_bodies.get(&key)?;
        let event = &self.activity[pending.event];
        let header = event.packet;
        // A fully retransmitted range contributes no bytes and must not end a body check.
        let consumed = pending.next.wrapping_sub(header.tcp_sequence) as usize;
        if !data.is_empty()
            && seq.wrapping_sub(header.tcp_sequence) as usize + data.len() <= consumed
        {
            return None;
        }
        let mut pending = self.pending_bodies.remove(&key)?;
        if data.is_empty() && !matches!(pending.check, BodyCheck::SmallHtml { .. }) {
            return None;
        }
        let timeout = if matches!(pending.check, BodyCheck::Html { .. }) {
            std::time::Duration::from_secs(crate::intelligence::SESSION_SECS)
        } else {
            crate::streams::TURNAROUND
        };
        if seq != pending.next
            || data.starts_with(b"HTTP/1.")
            || p.time.checked_sub(header.time)? > timeout
        {
            return None;
        }
        pending.next = seq.wrapping_add(data.len() as u32);
        let kind = match pending.check {
            BodyCheck::SmallHtml { bytes, length } => {
                let total = bytes + data.len();
                let closed = matches!(p.protocol, Protocol::Tcp("FIN"));
                if total > length.unwrap_or(SMALL_HTML) {
                    return None;
                }
                if bytes == 0
                    && length.is_some()
                    && let Some(kind) = zip_entry_kind(data)
                {
                    return Some(Message::FilePrefix {
                        header: header.frame,
                        kind,
                    });
                }
                if total > 0 && length.map_or(closed, |n| total == n) {
                    if let Message::Response {
                        small_html,
                        body_end,
                        ..
                    } = &mut self.activity[pending.event].message
                    {
                        *small_html = Some(total);
                        *body_end = Some(p.frame);
                    }
                } else if !closed {
                    pending.check = BodyCheck::SmallHtml {
                        bytes: total,
                        length,
                    };
                    self.pending_bodies.insert(key, pending);
                }
                return None;
            }
            BodyCheck::ContactForm(size) => {
                return (data.len() == size && contact_fields(data)).then_some(
                    Message::ContactFormBody {
                        header: header.frame,
                    },
                );
            }
            BodyCheck::Prefix(limit) => {
                let Message::Response { mime, .. } = &event.message else {
                    return None;
                };
                let body = &data[..limit.min(data.len())];
                if is_pe(body) {
                    FileKind::pe(mime)
                } else if opaque_prefix(mime, body) {
                    return Some(Message::BinaryPrefix {
                        header: header.frame,
                    });
                } else {
                    zip_entry_kind(body)?
                }
            }
            BodyCheck::PeOffset(skip) if skip >= data.len() => {
                pending.check = BodyCheck::PeOffset(skip - data.len());
                self.pending_bodies.insert(key, pending);
                return None;
            }
            BodyCheck::PeOffset(skip) => {
                let Message::Response { mime, .. } = &event.message else {
                    return None;
                };
                data[skip..]
                    .starts_with(b"PE\0\0")
                    .then(|| FileKind::pe(mime))?
            }
            BodyCheck::Html { left, mut chunk } => {
                let data = &data[..left.min(data.len())];
                let mut decoded = Vec::new();
                let sample = if let Some(state) = &mut chunk {
                    state.read(data, &mut decoded)?;
                    decoded.as_slice()
                } else {
                    data
                };
                if font_prompt(sample) {
                    return Some(Message::FontPrompt {
                        header: header.frame,
                    });
                }
                if fake_warning(sample) {
                    return Some(Message::WarningText {
                        header: header.frame,
                    });
                }
                if left > data.len() && !matches!(chunk, Some(Chunk::Done)) {
                    pending.check = BodyCheck::Html {
                        left: left - data.len(),
                        chunk,
                    };
                    self.pending_bodies.insert(key, pending);
                }
                return None;
            }
        };
        Some(Message::FilePrefix {
            header: header.frame,
            kind,
        })
    }
}

// Only allow display-safe ASCII, including when the source deliberately injects markup or ANSI.
fn clean(value: &str, limit: usize) -> String {
    value
        .chars()
        .take(limit)
        .map(|c| {
            if c.is_ascii_alphanumeric() || ".-_:/+[]".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn filename(value: &str) -> String {
    let path = value.split(['?', '#']).next().unwrap_or("");
    let base = path.rsplit(['/', '\\']).next().unwrap_or("");
    if base.len() > 48 && !base.contains('.') {
        return REDACTED.to_owned();
    }
    clean(base, 96)
}

fn header<'a>(headers: &[httparse::Header<'a>], key: &str) -> &'a str {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(key))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .unwrap_or("")
        .trim()
}

// Keep at most one event per frame. Discard identifiers and chat text.
fn irc(data: &[u8]) -> Option<Message> {
    if !matches!(data, [b'U' | b'J' | b':', ..])
        && !data.starts_with(b"NICK ")
        && !data.starts_with(b"MODE ")
    {
        return None;
    }
    // Registration and welcome messages can follow other commands in the same segment.
    for line in data.split_inclusive(|&b| b == b'\n').take(8) {
        if line.len() > 512 {
            return None;
        }
        let line = std::str::from_utf8(line.strip_suffix(b"\r\n")?).ok()?;
        if let Some(message) = irc_line(line) {
            return Some(message);
        }
        if !(line.starts_with("NICK ") || line.starts_with("MODE ") || line.starts_with(':')) {
            break;
        }
    }
    None
}

fn irc_line(line: &str) -> Option<Message> {
    if line.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let mut fields = line.split_ascii_whitespace();
    match fields.next()? {
        "USER" if fields.nth(3)?.starts_with(':') => Some(Message::IrcUser),
        "JOIN" if !fields.next()?.strip_prefix('#')?.is_empty() => Some(Message::IrcJoin),
        server
            if server.starts_with(':')
                && server.len() > 1
                && fields.next()? == "001"
                && fields.nth(1)?.starts_with(':') =>
        {
            Some(Message::IrcWelcome)
        }
        _ => None,
    }
}

fn http(data: &[u8], follow: &mut Option<BodyCheck>) -> Option<Message> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    if data.starts_with(b"HTTP/1.") {
        let mut res = httparse::Response::new(&mut headers);
        let httparse::Status::Complete(offset) = res.parse(data).ok()? else {
            return None;
        };
        let mut disposition = header(res.headers, "Content-Disposition").split(';');
        let attachment = disposition
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("attachment"));
        let name = disposition
            .find_map(|s| {
                let (key, value) = s.trim().split_once('=')?;
                key.eq_ignore_ascii_case("filename")
                    .then(|| filename(value.trim().trim_matches('"')))
            })
            .unwrap_or_default();
        let mime = header(res.headers, "Content-Type")
            .split(';')
            .next()
            .unwrap_or("");
        let mut chunks = Vec::new();
        let mut chunk = None;
        let (raw, size, framed) =
            body_prefix(res.headers, &data[offset..], &mut chunks, &mut chunk);
        let mut decoded = Vec::new();
        let gzip = header(res.headers, "Content-Encoding").eq_ignore_ascii_case("gzip");
        let body = if gzip {
            gzip_prefix(raw, framed, &mut decoded);
            decoded.as_slice()
        } else {
            raw
        };
        let complete = framed && !gzip;
        let html = mime.eq_ignore_ascii_case("text/html");
        let plain = mime.eq_ignore_ascii_case("text/plain");
        let ip_only = complete && (plain || html) && ip_check(body, html);
        let entry = zip_entry_kind(body);
        let pe_encoding = encoded_pe(body);
        let status = res.code?;
        let warning = status == 200 && html && fake_warning(body);
        let font_prompt = status == 200 && html && font_prompt(body);
        // A close-delimited body is complete only on a contiguous server FIN.
        if status == 200
            && !complete
            && !warning
            && !res.headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("Content-Encoding")
                    || h.name.eq_ignore_ascii_case("Transfer-Encoding")
            })
        {
            let close = header(res.headers, "Connection").eq_ignore_ascii_case("close")
                && !res
                    .headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case("Content-Length"));
            if html
                && body.len() <= SMALL_HTML
                && (close || size.is_some_and(|n| n <= SMALL_HTML as u64))
            {
                *follow = Some(BodyCheck::SmallHtml {
                    bytes: body.len(),
                    length: size.map(|n| n as usize),
                });
            } else if let Some(n) = size
                && offset == data.len()
                && n >= 30
            {
                *follow = Some(BodyCheck::Prefix(n.min(u32::MAX as u64) as usize));
            } else if let Some(n) = size
                && let Some(pos) = pe_offset(body)
                && (body.len()..=128 * 1024).contains(&pos)
                && (pos + 4) as u64 <= n
            {
                *follow = Some(BodyCheck::PeOffset(pos - body.len()));
            }
        }
        if status == 200
            && html
            && !warning
            && !font_prompt
            && !complete
            && !gzip
            && follow.is_none()
            && !body.is_empty()
        {
            let used = data.len() - offset;
            let limit = size.unwrap_or(HTML_LIMIT as u64).min(HTML_LIMIT as u64) as usize;
            if used < limit && (size.is_some() || chunk.is_some()) {
                *follow = Some(BodyCheck::Html {
                    left: limit - used,
                    chunk,
                });
            }
        }
        return Some(Message::Response {
            status,
            name,
            attachment,
            mime: clean(mime, 72),
            size,
            archive_mismatch: (plain || mime.eq_ignore_ascii_case("application/log"))
                && ((body.len() >= 32 && body.starts_with(b"7z\xbc\xaf\x27\x1c"))
                    || zip_filename(body).is_some()),
            missing_zip_header: status == 200
                && mime.eq_ignore_ascii_case("application/zip")
                && !gzip
                && !res
                    .headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case("Content-Range"))
                && !body.starts_with(b"PK")
                && !body.starts_with(b"MZ")
                && body.get(..512).is_some_and(|s| control_bytes(s) >= 32),
            flash_version: (mime.eq_ignore_ascii_case("application/x-shockwave-flash")
                && body.len() >= 8
                && matches!(&body[..3], b"FWS" | b"CWS" | b"ZWS")
                && (1..=50).contains(&body[3])
                && u32::from_le_bytes(body[4..8].try_into().unwrap()) >= 8)
                .then(|| body[3]),
            pe: is_pe(body) || pe_encoding.is_some(),
            pe_encoding,
            zipped_script: entry == Some(FileKind::ZippedScript),
            zipped_program: entry == Some(FileKind::ZippedProgram),
            ip_only,
            binary_html: matches!(status, 200 | 404) && html && !gzip && binary_prefix(body),
            gzip: gzip && !body.is_empty(),
            fake_warning: warning,
            font_prompt,
            public_key_envelope: status == 200
                && complete
                && html
                && body
                    .trim_ascii()
                    .strip_prefix(b"-----BEGIN PUBLIC KEY-----")
                    .and_then(|s| s.strip_suffix(b"-----END PUBLIC KEY-----"))
                    .is_some_and(|s| !s.trim_ascii().is_empty()),
            opaque_download: status == 200 && opaque_prefix(mime, body),
            created: status == 201 && complete && plain && body == b"Created",
            small_html: (status == 200
                && complete
                && html
                && (1..=SMALL_HTML).contains(&body.len()))
            .then_some(body.len()),
            body_end: None,
            page_redirect: if status == 200 && framed && html && body.len() <= 512 {
                page_redirect(body)
            } else {
                None
            },
            https_redirect: if matches!(status, 301..=303 | 307 | 308)
                && res
                    .headers
                    .iter()
                    .filter(|h| h.name.eq_ignore_ascii_case("Location"))
                    .count()
                    == 1
            {
                https_target(header(res.headers, "Location"))
            } else {
                None
            },
        });
    }
    if ![b"GET ".as_slice(), b"POST ", b"HEAD ", b"PUT "]
        .iter()
        .any(|m| data.starts_with(m))
    {
        return None;
    }
    let mut req = httparse::Request::new(&mut headers);
    let httparse::Status::Complete(offset) = req.parse(data).ok()? else {
        return None;
    };
    let host = header(req.headers, "Host");
    let size = if req.method == Some("POST")
        && !req
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("Transfer-Encoding"))
        && req
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("Content-Length"))
            .count()
            == 1
    {
        header(req.headers, "Content-Length").parse::<u64>().ok()
    } else {
        None
    };
    let mime = header(req.headers, "Content-Type");
    let no_agent = !req
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("User-Agent"));
    let malformed_form = size == Some((data.len() - offset) as u64)
        && no_agent
        && multipart_form(mime, &data[offset..], ',');
    let form = size.is_some_and(|n| n > 0)
        && mime
            .split(';')
            .next()?
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded");
    let body = &data[offset..];
    let unencoded = !req
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("Content-Encoding"));
    let contact_form = form && unencoded && size == Some(body.len() as u64) && contact_fields(body);
    if form
        && unencoded
        && body.is_empty()
        && let Some(n @ 1..=65535) = size
    {
        *follow = Some(BodyCheck::ContactForm(n as usize));
    }
    let name = filename(req.path?);
    let referred_script = req.method == Some("GET")
        && name.to_ascii_lowercase().ends_with(".js")
        && header(req.headers, "Referer")
            .split_once("://")
            .is_some_and(|(scheme, rest)| {
                matches!(scheme, "http" | "https")
                    && rest.split_once('/').is_some_and(|(domain, _)| {
                        valid_host(domain).is_some()
                            && domain.contains('.')
                            && domain.parse::<IpAddr>().is_err()
                    })
            });
    // Keep only the product match. User-Agent can contain identifying information.
    let netsupport = form
        && header(req.headers, "User-Agent")
            .split_once('/')
            .is_some_and(|(product, version)| {
                product.eq_ignore_ascii_case("NetSupport Manager")
                    && version
                        .split('.')
                        .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
            });
    let query = req.path?.split_once('?').map(|(_, q)| q);
    let hex_field = query
        .and_then(|query| {
            query.split('&').find_map(|part| {
                let value = part.split_once('=').map_or(part, |(_, value)| value);
                (value.len() >= 128 && varied_hex(value.as_bytes()))
                    .then_some(HexField::Query(value.len()))
            })
        })
        .or_else(|| {
            if !(form && no_agent && unencoded && size == Some(body.len() as u64)) {
                return None;
            }
            let (key, value) = std::str::from_utf8(body).ok()?.split_once('=')?;
            (key.len() >= 16
                && value.len() >= 32
                && !value.contains('&')
                && varied_hex(key.as_bytes()))
            .then_some(HexField::FormKey(key.len()))
        });
    let query_len = query
        .map(str::len)
        .filter(|&n| req.method == Some("GET") && n >= 64);
    Some(Message::Request {
        method: req.method?.to_string(),
        size,
        binary: size.is_some_and(|n| n > 0)
            && mime.eq_ignore_ascii_case("application/octet-stream"),
        untyped_binary: size == Some(body.len() as u64)
            && unencoded
            && !req
                .headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("Content-Type"))
            && binary_prefix(body),
        referred_script,
        form,
        contact_form,
        device_profile: req.method == Some("GET") && query.is_some_and(device_profile),
        netsupport,
        malformed_form,
        multipart: unencoded && size == Some(body.len() as u64) && multipart_form(mime, body, ';'),
        hex_field,
        query_len,
        query_without_agent: query_len.filter(|_| no_agent),
        host_only: req.method == Some("GET") && !host.is_empty() && req.headers.len() == 1,
        host: if host.len() <= 260 {
            clean(host, 260).to_ascii_lowercase()
        } else {
            REDACTED.into()
        },
        name,
    })
}

// Accept a single address or a short, explicitly labeled result. Never retain the address.
fn ip_check(body: &[u8], html: bool) -> bool {
    if body.len() > 512 {
        return false;
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    if text.trim().parse::<IpAddr>().is_ok() {
        return true;
    }
    let text = text.to_ascii_lowercase();
    let value = if html {
        let Some((head, rest)) = text.split_once("<body>") else {
            return false;
        };
        let Some((result, tail)) = rest.split_once("</body>") else {
            return false;
        };
        if head.contains("<script") || !matches!(tail.trim(), "" | "</html>") {
            return false;
        }
        result
    } else {
        &text
    };
    value.split_once(':').is_some_and(|(label, address)| {
        matches!(
            label.trim(),
            "ip" | "ip address" | "your ip" | "your ip address" | "current ip address"
        ) && address.trim().parse::<IpAddr>().is_ok()
    })
}

// Ignore padding and simple counters. Keep the field length, never its value.
fn varied_hex(value: &[u8]) -> bool {
    if !value.len().is_multiple_of(2) {
        return false;
    }
    let mut digits = 0u16;
    for &byte in value {
        let Some(n) = char::from(byte).to_digit(16) else {
            return false;
        };
        digits |= 1 << n;
    }
    digits.count_ones() >= 8
}

// Retain only the match. Query parameters can identify a machine or its owner.
fn device_profile(query: &str) -> bool {
    let query = query.to_ascii_lowercase();
    let (mut device, mut os) = (false, false);
    for field in query.split('&') {
        let Some((key, value)) = field.split_once('=') else {
            continue;
        };
        match key {
            "mac" | "macaddr" | "mac_address" => {
                device |= value.len() == 17
                    && ['-', ':'].iter().any(|&sep| {
                        value
                            .split(sep)
                            .all(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    });
            }
            "hostname" | "computername" | "device_name" => {
                device |= (2..=63).contains(&value.len())
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && value.bytes().any(|b| b.is_ascii_alphabetic());
            }
            "os" | "osname" => {
                os |= value.starts_with("windows")
                    || value.starts_with("linux")
                    || value.starts_with("macos")
            }
            _ => {}
        }
        if let Some((name, platform)) = value.split_once("windows")
            && (name.contains("-pc)") || name.contains("desktop-") || name.contains("laptop-"))
            && (platform.contains("32bit") || platform.contains("64bit"))
        {
            return true;
        }
    }
    device && os
}

// Inspect field names only. A populated field does not establish the value is genuine.
fn contact_fields(body: &[u8]) -> bool {
    let (mut email, mut phone, mut address) = (false, false, false);
    if !body.is_ascii() || body.iter().any(u8::is_ascii_control) {
        return false;
    }
    for field in body.split(|&c| c == b'&') {
        let Some(index) = field.iter().position(|&c| c == b'=') else {
            return false;
        };
        let key = &field[..index];
        if field.len() == index + 1 {
            continue;
        }
        email |= key.eq_ignore_ascii_case(b"email");
        phone |= key.eq_ignore_ascii_case(b"phone") || key.eq_ignore_ascii_case(b"mobile");
        address |= key.eq_ignore_ascii_case(b"zip")
            || key.eq_ignore_ascii_case(b"postcode")
            || key.eq_ignore_ascii_case(b"address");
    }
    email && phone && address
}

fn valid_host(host: &str) -> Option<&str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.len() > 253
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(host)
}

// Recognize a narrow set of immediate jumps without executing scripts or retaining URLs.
fn page_redirect(body: &[u8]) -> Option<(String, bool)> {
    let text = std::str::from_utf8(body).ok()?.to_ascii_lowercase();
    if text.contains("<!--") || text.contains("<body") && !text.contains("<body></body>") {
        return None;
    }
    let url = if let Some((_, content)) = text.split_once("<meta http-equiv=\"refresh\" content=\"")
    {
        let (delay, value) = content.split_once('"')?.0.split_once(';')?;
        if !(0.0..=1.0).contains(&delay.trim().parse::<f64>().ok()?) {
            return None;
        }
        let value = value.trim();
        value.strip_prefix("url=").unwrap_or(value)
    } else {
        let script = text.split_once("<script")?.1.split_once('>')?.1;
        script
            .trim_start()
            .strip_prefix("var url=\"")?
            .split_once("\";top.location=url;</script>")?
            .0
    };
    let (scheme, rest) = url.trim().split_once("://")?;
    let host = valid_host(rest.split(['/', '?', '#']).next()?)?;
    (matches!(scheme, "http" | "https") && host.contains('.') && host.parse::<IpAddr>().is_err())
        .then(|| (host.to_owned(), scheme == "https"))
}

// Keep the authority and recognized suffix only. Never retain redirect paths or tokens.
fn https_target(location: &str) -> Option<HttpsRedirect> {
    let (scheme, rest) = location.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let target = rest.split(['?', '#']).next()?;
    let (authority, path) = target.split_once('/').unwrap_or((target, ""));
    let (host, port) = match authority.split_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => {
            (name, port.parse::<u16>().ok()?)
        }
        Some(_) => return None,
        None => (authority, 443),
    };
    let host = valid_host(host)?;
    if port == 0 {
        return None;
    }
    let extension = path
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .filter(|ext| ext.len() <= 3)
        .map(str::to_ascii_lowercase)
        .filter(|ext| {
            program_extension(ext)
                || matches!(ext.as_str(), "zip" | "7z" | "rar" | "hta" | "ps1" | "vbs")
        });
    Some(HttpsRedirect {
        host: host.to_ascii_lowercase(),
        port,
        extension,
    })
}

fn opaque_prefix(mime: &str, body: &[u8]) -> bool {
    (mime.is_empty()
        || mime.eq_ignore_ascii_case("text/plain")
        || mime.eq_ignore_ascii_case("application/octet-stream"))
        && body.len() >= 512
        && !body.starts_with(b"MZ")
        && !body.starts_with(b"PK\x03\x04")
        && control_bytes(&body[..128]) >= 8
}

fn control_bytes(sample: &[u8]) -> usize {
    sample
        .iter()
        .filter(|b| b.is_ascii_control() && !b.is_ascii_whitespace())
        .count()
}

// Non-ASCII text alone is common. Require non-whitespace control bytes as well.
fn binary_prefix(body: &[u8]) -> bool {
    let Some(sample) = body.get(..128) else {
        return false;
    };
    let controls = control_bytes(sample);
    controls >= 24 || (controls >= 8 && sample.iter().filter(|b| !b.is_ascii()).count() >= 32)
}

fn multipart_form(mime: &str, body: &[u8], separator: char) -> bool {
    let Some((kind, value)) = mime.split_once(separator) else {
        return false;
    };
    let Some(boundary) = value.trim().strip_prefix("boundary=") else {
        return false;
    };
    kind.eq_ignore_ascii_case("multipart/form-data")
        && (1..=70).contains(&boundary.len())
        && boundary
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && body
            .strip_prefix(format!("--{boundary}\r\n").as_bytes())
            .and_then(|part| part.get(..b"Content-Disposition: form-data;".len()))
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"Content-Disposition: form-data;"))
        && body
            .strip_suffix(b"\r\n")
            .unwrap_or(body)
            .ends_with(format!("\r\n--{boundary}--").as_bytes())
}

// A captured first chunk can end mid-stream. Reject corruption and incomplete whole bodies.
fn gzip_prefix(raw: &[u8], complete: bool, out: &mut Vec<u8>) {
    if !raw.starts_with(&[0x1f, 0x8b, 8]) {
        return;
    }
    if let Err(err) = GzDecoder::new(raw).take(4096).read_to_end(out)
        && (complete || err.kind() != io::ErrorKind::UnexpectedEof)
    {
        out.clear();
    }
}

fn font_prompt(body: &[u8]) -> bool {
    let contains = |s: &[u8]| body.windows(s.len()).any(|w| w.eq_ignore_ascii_case(s));
    contains(b".exe")
        && contains(b"font pack")
        && contains(b"download")
        && contains(b"update")
        && (contains(b"font wasn") || contains(b"onclick="))
}

fn fake_warning(body: &[u8]) -> bool {
    let sample = &body[..body.len().min(4096)];
    let contains = |text: &[u8]| {
        sample
            .windows(text.len())
            .any(|w| w.eq_ignore_ascii_case(text))
    };
    (contains(b"alert")
        && contains(b"virus detected")
        && contains(b"your computer")
        && (contains(b"defender") || contains(b"call ") || contains(b"support")))
        || (contains(b"infected")
            && contains(b"call ")
            && contains(b"support")
            && contains(b"immediately")
            && contains(b"do not ")
            && contains(b"close"))
}

fn body_prefix<'a>(
    headers: &[httparse::Header],
    data: &'a [u8],
    chunks: &'a mut Vec<u8>,
    continuation: &mut Option<Chunk>,
) -> (&'a [u8], Option<u64>, bool) {
    let transfer = header(headers, "Transfer-Encoding");
    let encoding = header(headers, "Content-Encoding");
    let mut lengths = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("Content-Length"));
    let has_length = lengths.next().is_some();
    let size = header(headers, "Content-Length").parse::<u64>().ok();
    if has_length && (size.is_none() || lengths.next().is_some() || !transfer.is_empty()) {
        return (&[], None, false);
    }
    if ["Content-Encoding", "Transfer-Encoding"]
        .iter()
        .any(|name| {
            let mut fields = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
            fields.next().is_some() && (header(headers, name).is_empty() || fields.next().is_some())
        })
        || !(encoding.is_empty()
            || encoding.eq_ignore_ascii_case("identity")
            || encoding.eq_ignore_ascii_case("none")
            || encoding.eq_ignore_ascii_case("gzip"))
    {
        return (&[], size, false);
    }
    if transfer.is_empty() {
        return match size {
            Some(n) if n <= data.len() as u64 => (&data[..n as usize], size, true),
            _ => (data, size, false),
        };
    }
    if !transfer.eq_ignore_ascii_case("chunked") {
        return (&[], None, false);
    }
    let mut state = Chunk::Size;
    let Some(complete) = state.read(data, chunks) else {
        return (&[], None, false);
    };
    if !matches!(state, Chunk::Done) {
        *continuation = Some(state);
    }
    (chunks, None, complete)
}

// Only framing state survives across packets. Never join unrelated HTTP bodies.
enum Chunk {
    Size,
    Data(u64),
    Cr,
    Lf,
    Done,
}

impl Chunk {
    fn read(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Option<bool> {
        while !data.is_empty() {
            match *self {
                Self::Size => {
                    let httparse::Status::Complete((offset, n)) =
                        httparse::parse_chunk_size(data).ok()?
                    else {
                        // shortcut: stop at a split size line until bounded line buffering is needed.
                        *self = Self::Done;
                        return Some(false);
                    };
                    data = &data[offset..];
                    if n == 0 {
                        *self = Self::Done;
                        return Some(data.starts_with(b"\r\n"));
                    }
                    *self = Self::Data(n);
                }
                Self::Data(left) => {
                    let n = left.min(data.len() as u64);
                    out.extend_from_slice(&data[..n as usize]);
                    data = &data[n as usize..];
                    *self = if left == n {
                        Self::Cr
                    } else {
                        Self::Data(left - n)
                    };
                }
                Self::Cr => {
                    data = data.strip_prefix(b"\r")?;
                    *self = Self::Lf;
                }
                Self::Lf => {
                    data = data.strip_prefix(b"\n")?;
                    *self = Self::Size;
                }
                Self::Done => break,
            }
        }
        Some(false)
    }
}

pub(crate) fn program_extension(ext: &str) -> bool {
    matches!(ext, "exe" | "dll" | "msi" | "scr" | "com")
}

pub(crate) fn script_extension(ext: &str) -> bool {
    matches!(
        ext,
        "js" | "jse" | "vbs" | "vbe" | "ps1" | "hta" | "wsf" | "bat" | "cmd"
    )
}

// Only inspect the first ZIP local header. Never open entries or keep their names.
fn zip_filename(body: &[u8]) -> Option<&str> {
    if body.len() < 30 || !body.starts_with(b"PK\x03\x04") {
        return None;
    }
    let name_len = usize::from(u16::from_le_bytes([body[26], body[27]]));
    let extra_len = usize::from(u16::from_le_bytes([body[28], body[29]]));
    if name_len > 255 || body.len() < 30 + name_len + extra_len {
        return None;
    }
    let name = std::str::from_utf8(&body[30..30 + name_len]).ok()?;
    (!name.is_empty() && !name.contains('\0')).then_some(name)
}

fn zip_entry_kind(body: &[u8]) -> Option<FileKind> {
    let ext = zip_filename(body)?.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        ext if script_extension(ext) => Some(FileKind::ZippedScript),
        ext if program_extension(ext) || ext == "jar" => Some(FileKind::ZippedProgram),
        _ => None,
    }
}

fn pe_offset(body: &[u8]) -> Option<usize> {
    if !body.starts_with(b"MZ") || body.len() < 64 {
        return None;
    }
    let offset = u32::from_le_bytes(body[60..64].try_into().unwrap()) as usize;
    (offset >= 64).then_some(offset)
}

fn is_pe(body: &[u8]) -> bool {
    pe_offset(body)
        .and_then(|n| body.get(n..))
        .is_some_and(|tail| tail.starts_with(b"PE\0\0"))
}

// Decode only complete encoding units in a bounded prefix, never the transferred file.
fn encoded_pe(body: &[u8]) -> Option<&'static str> {
    let (codec, unit, name) = match body {
        [b'T', b'V', b'o'..=b'r', ..] => (BASE64, 4, "Base64"),
        [b'4', b'd' | b'D', b'5', b'a' | b'A', ..] => (HEXLOWER_PERMISSIVE, 2, "Hex"),
        _ => return None,
    };
    let end = body.len().min(1024) / unit * unit;
    let prefix = codec.decode(&body[..end]).ok()?;
    is_pe(&prefix).then_some(name)
}

fn tls(data: &[u8]) -> Option<Message> {
    if data.get(5) != Some(&1) {
        return None;
    }
    let (_, record) = tls_parser::parse_tls_raw_record(data).ok()?;
    let [1, a, b, c, rest @ ..] = record.data else {
        return None;
    };
    let len = u32::from_be_bytes([0, *a, *b, *c]) as usize;
    let (trailing, hello) = tls_parser::parse_tls_handshake_client_hello(rest.get(..len)?).ok()?;
    if !trailing.is_empty() || hello.ciphers.is_empty() || hello.comp.is_empty() {
        return None;
    }
    let (unparsed, extensions) =
        tls_parser::parse_tls_client_hello_extensions(hello.ext.unwrap_or_default()).ok()?;
    for ext in extensions {
        if let TlsExtension::SNI(names) = ext {
            for (kind, name) in names {
                if kind == tls_parser::SNIType::HostName && !name.is_empty() && name.len() <= 254 {
                    return Some(Message::Tls(
                        clean(std::str::from_utf8(name).ok()?, 254).to_ascii_lowercase(),
                    ));
                }
            }
            return None;
        }
    }
    unparsed.is_empty().then_some(Message::TlsNoSni)
}

fn dns(data: &[u8]) -> Option<Message> {
    let h = dns_parser::Header::parse(data).ok()?;
    if h.questions != 1
        || data.len() > 4096
        || [h.answers, h.nameservers, h.additional]
            .into_iter()
            .any(|n| n > 100)
    {
        return None;
    }
    // A single first question needs no compression. Bound expansion before formatting it.
    let mut labels = data.get(12..)?;
    let mut length = 0;
    loop {
        let (&len, rest) = labels.split_first()?;
        if len == 0 {
            break;
        }
        length += usize::from(len) + 1;
        if len > 63 || length > 254 {
            return None;
        }
        labels = rest.get(usize::from(len)..)?;
    }
    let dns = dns_parser::Packet::parse(data).ok()?;
    let question = dns.questions.first()?;
    let name = clean(&question.qname.to_string(), 253).to_ascii_lowercase();
    let failed = !h.query && h.response_code == ResponseCode::NameError;
    let result = if h.query {
        format!("{:?} query", question.qtype)
    } else if failed {
        "NXDOMAIN".into()
    } else {
        let addresses: Vec<_> = dns
            .answers
            .iter()
            .filter_map(|answer| match &answer.data {
                RData::A(a) => Some(IpAddr::V4(a.0).to_string()),
                RData::AAAA(a) => Some(IpAddr::V6(a.0).to_string()),
                _ => None,
            })
            .take(4)
            .collect();
        if addresses.is_empty() {
            format!("{:?}", h.response_code)
        } else {
            addresses.join(", ")
        }
    };
    Some(Message::Dns {
        name,
        result,
        failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_and_tcp_have_independent_record_limits() {
        let mut traffic = Traffic {
            tcp_messages: 99_999,
            ..Traffic::default()
        };
        let mut packet = Packet {
            frame: 1,
            time: std::time::Duration::ZERO,
            src: "192.0.2.1:40000".parse().unwrap(),
            dst: "192.0.2.2:53".parse().unwrap(),
            length: 64,
            payload_len: 0,
            protocol: Protocol::Udp,
            tcp_sequence: 0,
        };
        let query = b"\0\x10\x01\0\0\x01\0\0\0\0\0\0\x01a\x04test\0\0\x01\0\x01";
        traffic.inspect(packet, query).unwrap();
        packet.protocol = Protocol::Tcp("PSH");
        let request = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        traffic.inspect(packet, request).unwrap();
        assert!(traffic.inspect(packet, request).is_err());
        packet.protocol = Protocol::Udp;
        traffic.inspect(packet, query).unwrap();
        assert_eq!(traffic.activity.len(), 3);
    }

    #[test]
    fn extracts_sni_only_from_a_complete_client_hello() {
        let mut hello = vec![22, 3, 1, 0, 65, 1, 0, 0, 61, 3, 3];
        hello.extend([0; 32]);
        hello.extend([0, 0, 2, 0x13, 1, 1, 0, 0, 18, 0, 0, 0, 14, 0, 12, 0, 0, 9]);
        hello.extend(b"Site.Test");
        assert!(matches!(tls(&hello), Some(Message::Tls(name)) if name == "site.test"));
        hello.pop();
        assert!(tls(&hello).is_none());
    }

    #[test]
    fn warning_requires_an_infection_claim_and_context() {
        assert!(fake_warning(
            b"Security ALERT. Virus detected on your computer. Call support."
        ));
        assert!(!fake_warning(
            b"Support article about virus detected alerts"
        ));
        assert!(!fake_warning(
            b"Your computer has a new security alert. Call support."
        ));
    }

    #[test]
    fn suppresses_sensitive_and_unsafe_display_text() {
        assert_eq!(filename("/path/to/item.js?q=secret#ref"), "item.js");
        assert_eq!(filename(&"a".repeat(60)), REDACTED);
        assert_eq!(clean("\x1b<script>\n", 20), "__script__");
        assert!(dns(b"\0\x10\x81\x83\0\x01\0\0\0\0\0\0\xc0\x0c\0\x01\0\x01").is_none());
        assert!(http(b"HTTP/1.1 200 OK\r\nContent-Type:", &mut None).is_none());
    }
}
