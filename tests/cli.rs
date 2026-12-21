use beacontrail::{Baseline, FileKind, Rule, Trainer, analyze, analyze_with_model, demo, report};
use etherparse::PacketBuilder;
use std::{fs, io, process::Command, time::Duration};

fn header() -> Vec<u8> {
    [0xa1b2c3d4u32, 0x00040002, 0, 0, 65535, 1]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect()
}

fn append(pcap: &mut Vec<u8>, seconds: u32, fraction: u32, bytes: &[u8]) {
    let len = bytes.len() as u32;
    for word in [seconds, fraction, len, len] {
        pcap.extend(word.to_le_bytes());
    }
    pcap.extend(bytes);
}

#[test]
fn demo_preserves_syn_frames_and_report_evidence() {
    let data = analyze(&demo::capture()[..]).unwrap();
    assert_eq!(
        (data.stats.frames, data.stats.tcp, data.stats.udp),
        (62, 44, 18)
    );
    assert_eq!(
        (data.stats.hosts, data.stats.attempts, data.stats.replies),
        (6, 28, 8)
    );
    assert_eq!(data.findings.len(), 2);
    assert_eq!(
        data.findings[0].filter(),
        "frame.number in {1, 7, 12, 38, 43, 49, 54, 60}"
    );
    assert_eq!(data.findings[1].span(), Duration::from_millis(7600));
    let (mut text, mut html) = (Vec::new(), Vec::new());
    report::write_summary(&mut text, &data).unwrap();
    report::write_html(&mut html, &data, true).unwrap();
    let text = String::from_utf8(text).unwrap();
    let html = String::from_utf8(html).unwrap();
    for hit in &data.findings {
        for value in [hit.filter(), hit.measurement()] {
            assert!(text.contains(&value) && html.contains(&value));
        }
    }
    assert!(html.contains("SYNTHETIC DEMO"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("https://"));
}

#[test]
fn mixed_capture_counts_skips_and_never_reports_payload() {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    PacketBuilder::ethernet2([2; 6], [4; 6])
        .ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
        .tcp(50000, 443, 777, 4096)
        .syn()
        .write(&mut ipv4, &[])
        .unwrap();
    PacketBuilder::ethernet2([2; 6], [4; 6])
        .ipv6([1; 16], [2; 16], 64)
        .udp(50001, 53)
        .write(&mut ipv6, b"DO_NOT_PRINT_PAYLOAD")
        .unwrap();
    let mut fragments = ipv4.clone();
    fragments[20] = 0x20;
    let mut unsupported = vec![0; 60];
    unsupported[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    let mut input = header();
    for packet in [&[1u8, 2][..], &ipv4, &ipv6, &fragments, &unsupported] {
        append(&mut input, 100, 100, packet);
    }
    let data = analyze(input.as_slice()).unwrap();
    let s = &data.stats;
    assert_eq!((s.frames, s.hosts, s.tcp, s.udp), (5, 4, 1, 1));
    assert_eq!((s.malformed, s.fragments, s.unsupported), (1, 1, 1));
    assert_eq!(data.packets[0].frame, 2);
    let mut output = Vec::new();
    report::write_html(&mut output, &data, false).unwrap();
    let html = String::from_utf8(output).unwrap();
    assert!(!html.contains("DO_NOT_PRINT_PAYLOAD"));
    assert!(html.contains("No matching patterns"));
}

#[test]
fn time_range_handles_out_of_order_and_both_precisions() {
    let mut input = header();
    append(&mut input, 100, 999, &[]);
    append(&mut input, 100, 1, &[]);
    assert_eq!(
        analyze(input.as_slice()).unwrap().stats.duration(),
        Duration::from_micros(998)
    );
    input[..4].copy_from_slice(&0xa1b23c4du32.to_le_bytes());
    assert_eq!(
        analyze(input.as_slice()).unwrap().stats.duration(),
        Duration::from_nanos(998)
    );
    for word in input.as_chunks_mut::<4>().0 {
        word.reverse();
    }
    input[4..8].copy_from_slice(&[0, 2, 0, 4]);
    assert_eq!(
        analyze(input.as_slice()).unwrap().stats.duration(),
        Duration::from_nanos(998)
    );
}

#[test]
fn rejects_corrupt_and_unsupported_files() {
    assert!(
        analyze(&b"PK\x03\x04"[..])
            .err()
            .unwrap()
            .to_string()
            .contains("ZIP archive")
    );
    let mut bytes = header();
    assert_eq!(analyze(bytes.as_slice()).unwrap().stats.frames, 0);
    bytes[20] = 113;
    assert!(analyze(bytes.as_slice()).is_err());
    assert!(
        analyze(&[10, 13, 13, 10][..])
            .err()
            .unwrap()
            .to_string()
            .contains("PCAPNG")
    );
    let mut bytes = header();
    append(&mut bytes, 100, 1_000_000, &[]);
    assert!(analyze(bytes.as_slice()).is_err());
    let mut bytes = demo::capture();
    bytes.pop();
    assert!(analyze(bytes.as_slice()).is_err());
    let mut oversized = header();
    oversized.extend(
        [0u32, 0, u32::MAX, u32::MAX]
            .into_iter()
            .flat_map(u32::to_le_bytes),
    );
    assert!(analyze(oversized.as_slice()).is_err());
}

#[test]
fn cli_refuses_overwrites_and_partial_reports() -> io::Result<()> {
    let root = std::env::temp_dir().join(format!("beacontrail test {}", std::process::id()));
    fs::create_dir(&root)?;
    let capture = root.join("private capture.pcap");
    let html = root.join("result.html");
    let cli = || Command::new(env!("CARGO_BIN_EXE_beacontrail"));
    fs::write(&capture, demo::capture())?;
    let run = |path: &std::path::Path| cli().arg(&capture).arg("--html").arg(path).output();
    assert!(run(&html)?.status.success());
    assert!(!fs::read_to_string(&html)?.contains("private capture"));
    assert!(!run(&html)?.status.success());
    assert!(!run(&capture)?.status.success());
    assert_eq!(fs::read(&capture)?, demo::capture());
    fs::write(&capture, b"bad")?;
    let invalid = root.join("broken.html");
    assert!(!run(&invalid)?.status.success());
    assert!(!invalid.exists());
    assert_eq!(cli().arg("--bad").output()?.status.code(), Some(2));
    fs::remove_file(html)?;
    fs::remove_file(capture)?;
    fs::remove_dir(root)?;
    Ok(())
}

#[test]
#[ignore = "writes a demo capture for manual review"]
fn make_demo() -> io::Result<()> {
    std::fs::create_dir_all("target")?;
    let mut file = fs::File::create_new("target/demo.pcap")?;
    io::Write::write_all(&mut file, &demo::capture())
}

#[test]
fn detection_continues_beyond_the_packet_preview() {
    let udp = background_packet();
    let mut input = header();
    for _ in 0..10_000 {
        append(&mut input, 100, 100, &udp);
    }
    input.extend_from_slice(&demo::capture()[24..]);
    let data = analyze(input.as_slice()).unwrap();
    assert_eq!(data.packets.len(), 10_000);
    assert_eq!(data.stats.frames, 10_062);
    assert_eq!(data.findings.len(), 2);
    assert_eq!(data.findings[0].first().frame, 10_001);
}

#[test]
fn accepts_reads_shorter_than_the_global_header() {
    struct ShortReads<'a>(&'a [u8]);
    impl io::Read for ShortReads<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(7);
            self.0.read(&mut buf[..len])
        }
    }
    assert_eq!(
        analyze(ShortReads(&demo::capture())).unwrap().stats.frames,
        62
    );
}

#[test]
fn benign_health_checks_produce_a_review_lead() {
    let mut input = header();
    for index in 0..12u16 {
        let mut request = Vec::new();
        let mut response = Vec::new();
        let client = [192, 0, 2, 55];
        let server = [192, 0, 2, 99];
        let port = 40000 + index;
        let sequence = 2000 + u32::from(index);
        PacketBuilder::ethernet2([6; 6], [8; 6])
            .ipv4(client, server, 64)
            .tcp(port, 8080, sequence, 4096)
            .syn()
            .write(&mut request, &[])
            .unwrap();
        PacketBuilder::ethernet2([8; 6], [6; 6])
            .ipv4(server, client, 64)
            .tcp(8080, port, 5000, 4096)
            .syn()
            .ack(sequence + 1)
            .write(&mut response, &[])
            .unwrap();
        let seconds = 30 * u32::from(index);
        for (delay, packet) in [(0, request), (10_000, response)] {
            append(&mut input, seconds, delay, &packet);
        }
    }
    let data = analyze(input.as_slice()).unwrap();
    assert_eq!(data.stats.replies, 12);
    assert_eq!(data.findings.len(), 1);
    assert!(matches!(
        data.findings[0].rule,
        beacontrail::Rule::Beacon {
            mean: 30.0,
            cv: 0.0
        }
    ));
}

const CLIENT: [u8; 4] = [192, 0, 2, 10];
const SERVER: [u8; 4] = [198, 51, 100, 20];

fn http_packet(pcap: &mut Vec<u8>, second: u32, seq: u32, data: &[u8]) {
    tcp_data(
        pcap,
        second,
        seq,
        40000,
        (SERVER, 80),
        data.starts_with(b"HTTP/"),
        data,
    );
}

fn tcp_data(
    pcap: &mut Vec<u8>,
    second: u32,
    seq: u32,
    port: u16,
    peer: ([u8; 4], u16),
    reverse: bool,
    data: &[u8],
) {
    let client = (CLIENT, port);
    let ((src, sport), (dst, dport)) = if reverse {
        (peer, client)
    } else {
        (client, peer)
    };
    let mut bytes = Vec::new();
    PacketBuilder::ethernet2([2; 6], [4; 6])
        .ipv4(src, dst, 64)
        .tcp(sport, dport, seq, 8192)
        .ack(1)
        .write(&mut bytes, data)
        .unwrap();
    append(pcap, second, 0, &bytes);
}

fn udp_burst(input: &mut Vec<u8>, host: [u8; 4], start: u32, destinations: u8) {
    for i in 1..=destinations {
        let mut bytes = Vec::new();
        PacketBuilder::ethernet2([2; 6], [4; 6])
            .ipv4(host, [203, 0, 113, i], 64)
            .udp(40000, 12345)
            .write(&mut bytes, b"x")
            .unwrap();
        append(input, start, u32::from(i), &bytes);
    }
}

fn pe_response() -> Vec<u8> {
    // Just the two signature markers and offset, with no executable code.
    let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 68\r\n\r\nMZ".to_vec();
    response.extend([0; 58]);
    response.extend(64u32.to_le_bytes());
    response.extend(b"PE\0\0");
    response
}

#[test]
fn links_same_client_downloads_and_udp_with_original_evidence() {
    let mut input = header();
    http_packet(
        &mut input,
        1,
        1,
        b"GET /doc?token=QUERY_SECRET HTTP/1.1\r\nHost: files.test\r\nCookie: COOKIE_SECRET\r\n\r\n",
    );
    http_packet(&mut input, 2, 1, b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"report.JS\"\r\n\r\nBODY_SECRET");
    http_packet(
        &mut input,
        3,
        100,
        b"GET /file.dat HTTP/1.1\r\nHost: files.test\r\n\r\n",
    );
    http_packet(&mut input, 4, 100, &pe_response());
    udp_burst(&mut input, CLIENT, 5, 64);
    let analysis = analyze(input.as_slice()).unwrap();
    let hits = &analysis.findings;
    assert_eq!(hits.len(), 5);
    assert!(matches!(hits[0].rule, Rule::DownloadChain));
    assert_eq!(hits[0].filter(), "frame.number in {1, 2, 3, 4}");
    assert!(matches!(
        hits[1].rule,
        Rule::PeThenUdp {
            hosts: 64,
            port: 12345,
            ..
        }
    ));
    assert_eq!(hits[1].filter(), "frame.number in {3, 4, 5, 68}");
    let pair = &analysis.conversations[0];
    assert_eq!((pair.transport, pair.packets), ("tcp", 4));
    assert_eq!(
        pair.bytes(),
        analysis.packets[..4]
            .iter()
            .map(|p| u64::from(p.length))
            .sum::<u64>()
    );
    assert!(pair.from_a > 0 && pair.from_b > 0);
    let (mut html, mut text) = (Vec::new(), Vec::new());
    report::write_html(&mut html, &analysis, false).unwrap();
    report::write_summary(&mut text, &analysis).unwrap();
    for bytes in [html, text] {
        let report = String::from_utf8(bytes).unwrap();
        for hit in hits {
            assert!(report.contains(hit.title()) && report.contains(&hit.filter()));
        }
        assert!(report.contains("PE signature") && report.contains("report.JS"));
        for sensitive in ["QUERY_SECRET", "COOKIE_SECRET", "BODY_SECRET"] {
            assert!(!report.contains(sensitive));
        }
    }
}

#[test]
fn avoids_linking_unrelated_or_late_bursts_and_unverified_files() {
    for (host, start, count, valid_signature) in [
        (SERVER, 3, 64, true),
        (CLIENT, 123, 64, true),
        (CLIENT, 3, 63, true),
        (CLIENT, 3, 64, false),
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            1,
            1,
            b"GET /example.exe HTTP/1.1\r\nHost: files.test\r\n\r\n",
        );
        let mut response = pe_response();
        if !valid_signature {
            response.pop();
        }
        http_packet(&mut input, 2, 1, &response);
        udp_burst(&mut input, host, start, count);
        let data = analyze(input.as_slice()).unwrap();
        assert!(!data.findings.iter().any(|hit| hit.priority()));
        assert_eq!(
            data.findings
                .iter()
                .any(|hit| matches!(hit.rule, Rule::Fanout { .. })),
            count >= 64
        );
    }
}

#[test]
fn rejects_unsuccessful_empty_and_inline_script_downloads() {
    for response in [
        "HTTP/1.1 404 Missing\r\nContent-Type: application/msword\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nContent-Type: application/msword\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Type: application/msword\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Disposition: inline; filename=site.js\r\n\r\n",
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            0,
            1,
            b"GET /site.js HTTP/1.1\r\nHost: files.test\r\n\r\n",
        );
        http_packet(&mut input, 1, 1, response.as_bytes());
        assert!(analyze(input.as_slice()).unwrap().findings.is_empty());
    }
}

#[test]
fn pe_polling_needs_regular_distinct_requests_and_verified_responses() {
    for case in [
        "ok", "split", "name", "gap", "peer", "host", "mime", "status", "retry",
    ] {
        let mut input = header();
        for i in 0..8u32 {
            let last = i == 7;
            let t = 25 * i + 60 * u32::from(last && case == "gap");
            let name = if last && case == "name" { 0 } else { i };
            let peer = if last && case == "peer" {
                [203, 0, 113, 12]
            } else {
                SERVER
            };
            let host = if case == "host" {
                "updates.test".into()
            } else {
                std::net::Ipv4Addr::from(peer).to_string()
            };
            let get = format!("GET /part-{name}.bin?private HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let seq = if last && case == "retry" {
                1
            } else {
                i * 200 + 1
            };
            tcp_data(
                &mut input,
                t,
                seq,
                41234,
                (peer, 8900),
                false,
                get.as_bytes(),
            );
            let mut response = pe_response();
            if last && case == "mime" {
                response =
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/x-msdownload\r\n\r\nX".to_vec();
            } else if last && case == "status" {
                response[9..12].copy_from_slice(b"404");
            }
            let cut = response.len() - if case == "split" { 68 } else { 0 };
            tcp_data(
                &mut input,
                t + 1,
                seq,
                41234,
                (peer, 8900),
                true,
                &response[..cut],
            );
            if case == "split" {
                tcp_data(
                    &mut input,
                    t + 2,
                    seq + cut as u32,
                    41234,
                    (peer, 8900),
                    true,
                    &response[cut..],
                );
            }
        }
        let a = analyze(input.as_slice()).unwrap();
        let hit = a
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::PePolling { .. }));
        assert_eq!(hit.is_some(), matches!(case, "ok" | "split"), "{case}");
        if let Some(hit) = hit {
            assert!(hit.priority() && hit.measurement().contains("25.00 s"));
            assert_eq!(hit.evidence().len(), if case == "split" { 24 } else { 16 });
            let mut html = Vec::new();
            report::write_html(&mut html, &a, false).unwrap();
            let html = String::from_utf8(html).unwrap();
            assert!(html.contains(&hit.filter()) && !html.contains("private"));
        }
    }
}

#[test]
fn only_complete_rdp_exchanges_reclassify_a_periodic_service() {
    for case in ["ok", "length", "cookie", "reply", "late", "wrong socket"] {
        let mut input = header();
        for i in 0..8u16 {
            let client = 45000 + i;
            let t = 10 * u32::from(i);
            let mut syn = Vec::new();
            PacketBuilder::ethernet2([1; 6], [2; 6])
                .ipv4(CLIENT, SERVER, 64)
                .tcp(client, 8443, 99, 4096)
                .syn()
                .write(&mut syn, &[])
                .unwrap();
            append(&mut input, t, 0, &syn);
            let mut ack = Vec::new();
            PacketBuilder::ethernet2([2; 6], [1; 6])
                .ipv4(SERVER, CLIENT, 64)
                .tcp(8443, client, 199, 4096)
                .syn()
                .ack(100)
                .write(&mut ack, &[])
                .unwrap();
            append(&mut input, t, 10, &ack);
            let mut request = *b"\x03\0\0\x24\x1f\xe0\0\0\0\0\0Cookie: mstshash=SECRET\r\n";
            let mut confirm = *b"\x03\0\0\x0b\x06\xd0\0\0\x12\x34\0";
            if i == 7 {
                match case {
                    "length" => request[4] -= 1,
                    "cookie" => request[11] = b'X',
                    "reply" => confirm[5] = 0xe0,
                    _ => {}
                }
            }
            let start = t + 1 + 2 * u32::from(i == 7 && case == "late");
            tcp_data(
                &mut input,
                start,
                100,
                client,
                (SERVER, 8443),
                false,
                &request,
            );
            let port = client + u16::from(i == 7 && case == "wrong socket");
            tcp_data(&mut input, start, 200, port, (SERVER, 8443), true, &confirm);
        }
        let a = analyze(input.as_slice()).unwrap();
        if case == "ok" {
            let hit = a
                .findings
                .iter()
                .find(|h| matches!(h.rule, Rule::RdpReconnects { .. }))
                .unwrap();
            assert_eq!(hit.evidence().len(), 24);
            let mut text = Vec::new();
            report::write_summary(&mut text, &a).unwrap();
            let text = String::from_utf8(text).unwrap();
            assert!(text.contains("RDP connection confirm") && !text.contains("SECRET"));
            assert!(!text.contains("Possible C2"));
        } else {
            assert!(
                a.findings
                    .iter()
                    .any(|h| matches!(h.rule, Rule::Beacon { .. })),
                "{case}"
            );
        }
    }
}

#[test]
fn detects_application_polling_and_numeric_posts_without_counting_retries() {
    let mut input = header();
    let post = b"POST /sync HTTP/1.1\r\nHost: 198.51.100.20:80\r\n\r\n";
    for i in 0..2 {
        http_packet(&mut input, i * 30, 1 + i * 100, post);
        http_packet(&mut input, i * 30 + 1, 1 + i * 100, post);
    }
    assert!(analyze(input.as_slice()).unwrap().findings.is_empty());
    for i in 2..8 {
        http_packet(&mut input, i * 30, 1 + i * 100, post);
    }
    let data = analyze(input.as_slice()).unwrap();
    assert_eq!(data.stats.attempts, 0);
    assert_eq!(data.findings.len(), 2);
    assert!(data.findings.iter().any(|hit| matches!(
        hit.rule,
        Rule::HttpPolling {
            mean: 30.0,
            cv: 0.0
        }
    )));
    assert!(
        data.findings
            .iter()
            .any(|hit| matches!(hit.rule, Rule::DirectPost { peers: 1, .. })
                && hit.filter() == "frame.number in {1, 3, 5}")
    );
}

#[test]
fn tcp_heartbeats_need_new_bytes_and_prompt_reverse_data() {
    for (size, delay, retransmit, expected) in [
        (8, 1, false, true),
        (1, 1, false, false),
        (8, 3, false, false),
        (8, 1, true, false),
    ] {
        let mut input = header();
        for i in 0..8 {
            let seq = if retransmit { 10 } else { 10 + i * size };
            let request = &b"PRIVATE!"[..size as usize];
            for _ in 0..2 {
                tcp_data(
                    &mut input,
                    i * 20,
                    seq,
                    40000,
                    (SERVER, 9000),
                    false,
                    request,
                );
            }
            tcp_data(
                &mut input,
                i * 20 + delay,
                100 + i * 4,
                40000,
                (SERVER, 9000),
                true,
                b"PONG",
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(a.findings.len(), usize::from(expected));
        if expected {
            let hit = &a.findings[0];
            assert!(matches!(
                hit.rule,
                Rule::Heartbeat {
                    mean: 20.0,
                    bytes: 8,
                    ..
                }
            ));
            assert_eq!(hit.evidence().len(), 16);
            assert_eq!(hit.evidence()[1].packet.frame, 3);
            let mut html = Vec::new();
            report::write_html(&mut html, &a, false).unwrap();
            let html = String::from_utf8(html).unwrap();
            assert!(html.contains("8 B payload") && html.contains(&hit.filter()));
            assert!(!html.contains("PRIVATE!") && !html.contains("PONG"));
        }
    }
}

#[test]
fn reconnects_need_matching_sizes_in_both_directions() {
    for mismatch in [false, true] {
        let mut input = header();
        for i in 0..4u16 {
            let t = u32::from(i) * 45;
            tcp_data(&mut input, t, 1, 40000 + i, (SERVER, 8080), false, b"PING");
            let response = if mismatch && i == 2 {
                &b"BAD"[..]
            } else {
                b"PONG"
            };
            tcp_data(
                &mut input,
                t + 1,
                9,
                40000 + i,
                (SERVER, 8080),
                true,
                response,
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings.iter().any(|h| matches!(
                h.rule,
                Rule::Reconnect {
                    sent: 4,
                    received: 4,
                    ..
                }
            )),
            !mismatch
        );
    }
}

#[test]
fn rat_marker_needs_two_valid_length_fields() {
    for valid in [true, false] {
        let mut input = header();
        let mut data = *b"aaaaabbbbb\0\0\0\x0fx";
        tcp_data(&mut input, 0, 1, 40000, (SERVER, 900), false, &data);
        if !valid {
            data[13] = 14;
        }
        tcp_data(&mut input, 1, 1, 40000, (SERVER, 900), true, &data);
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::RatFraming)),
            valid
        );
    }
}

#[test]
fn distinguishes_chunked_pe_from_claimed_and_malformed_transfers() {
    let pe = pe_response();
    let body = &pe[pe.len() - 68..];
    for (prefix, kind) in [
        (
            "Transfer-Encoding: chunked\r\n\r\n44;ext=1\r\n",
            Some(FileKind::WindowsPe),
        ),
        ("Transfer-Encoding: chunked\r\n\r\n20\r\n", None),
        ("Transfer-Encoding: chunked\r\n\r\nXY\r\n", None),
        (
            "Content-Length: 68\r\nTransfer-Encoding: chunked\r\n\r\n44\r\n",
            None,
        ),
        (
            "Content-Type: application/x-msdownload\r\nContent-Length: 2\r\n\r\n",
            Some(FileKind::ProgramMime),
        ),
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            1,
            1,
            b"GET /file HTTP/1.1\r\nHost: a.test\r\n\r\n",
        );
        let mut response = format!("HTTP/1.1 200 OK\r\n{prefix}").into_bytes();
        response.extend(body);
        response.extend(b"\r\n0\r\n\r\n");
        http_packet(&mut input, 2, 1, &response);
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings.first().map(|h| match h.rule {
                Rule::Download { kind, .. } => kind,
                _ => panic!("unexpected finding"),
            }),
            kind
        );
    }
}

#[test]
fn posts_across_connections_show_replies_but_ignore_ordinary_success() {
    for (binary, status, expected) in [(true, 302, true), (false, 404, true), (false, 200, false)] {
        let mut input = header();
        let headers = if binary {
            "Content-Type: application/octet-stream\r\nContent-Encoding: binary\r\nContent-Length: 5\r\n"
        } else {
            ""
        };
        for i in 0..3u16 {
            let req = format!("POST /check HTTP/1.1\r\nHost: api.test\r\n{headers}\r\n");
            let res = format!("HTTP/1.1 {status} Reply\r\n\r\n");
            let t = u32::from(i) * 12;
            tcp_data(
                &mut input,
                t,
                1,
                40000 + i,
                (SERVER, 80),
                false,
                req.as_bytes(),
            );
            tcp_data(
                &mut input,
                t + 1,
                1,
                40000 + i,
                (SERVER, 80),
                true,
                res.as_bytes(),
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(a.findings.len(), usize::from(expected));
        if expected {
            assert!(matches!(a.findings[0].rule,Rule::PostSequence { binary: b } if b == binary));
            assert_eq!(a.findings[0].filter(), "frame.number in {1, 2, 3, 4, 5, 6}");
        }
    }
}

fn hello(name: &str) -> Vec<u8> {
    let mut record = vec![22, 3, 1, 0, 45, 1, 0, 0, 41, 3, 3];
    record.extend([0; 32]);
    record.extend([0, 0, 2, 0x13, 1, 1, 0]);
    if !name.is_empty() {
        let n = name.len() as u8;
        record[4] += 11 + n;
        record[8] += 11 + n;
        record.extend([0, 9 + n, 0, 0, 0, 5 + n, 0, 3 + n, 0, 0, n]);
        record.extend(name.as_bytes());
    }
    record
}

#[test]
fn tls_requires_correlated_metadata_and_rejects_partial_hellos() {
    for (name, count, rotate, expected) in [
        ("", 5, false, None),
        ("", 6, false, Some("Periodic TLS")),
        ("", 3, true, Some("TLS without SNI")),
        ("updates.test", 6, false, None),
        (
            "abcdefghijklmnop.onion.test",
            2,
            false,
            Some("Repeated TLS"),
        ),
        ("short.onion.test", 2, false, None),
        ("abcdefghijklmnop.onion.test", 1, false, None),
    ] {
        let mut input = header();
        let data = hello(name);
        for i in 0..count {
            let peer = if rotate {
                ([198, 51, 100, 10 + i], 4743)
            } else {
                (SERVER, 443)
            };
            tcp_data(
                &mut input,
                u32::from(i) * 30,
                1,
                40000 + u16::from(i),
                peer,
                false,
                &data,
            );
        }
        tcp_data(
            &mut input,
            200,
            1,
            50000,
            (SERVER, 443),
            false,
            &data[..data.len() - 1],
        );
        let a = analyze(&input[..]).unwrap();
        assert_eq!(a.activity.len(), usize::from(count));
        assert_eq!(a.findings.len(), usize::from(expected.is_some()));
        if let Some(title) = expected {
            assert!(a.findings[0].title().starts_with(title));
        }
        if name.is_empty() && count == 5 {
            assert!(a.coverage_note().contains('5'));
        }
    }
}

#[test]
fn ip_lookup_correlates_only_a_different_peer_within_ten_seconds() {
    for (peer, time, expected) in [
        (SERVER, 2, false),
        ([203, 0, 113, 1], 11, true),
        ([203, 0, 113, 1], 12, false),
    ] {
        let mut input = header();
        http_packet(&mut input, 0, 1, b"GET / HTTP/1.1\r\nHost: ip.test\r\n\r\n");
        http_packet(&mut input,1,1,b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n203.0.113.7\r\n0\r\n\r\n");
        tcp_data(&mut input, time, 1, 40001, (peer, 443), false, &hello(""));
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::IpLookupThenContact { tls: true })),
            expected
        );
        let mut text = Vec::new();
        report::write_summary(&mut text, &a).unwrap();
        assert!(!String::from_utf8(text).unwrap().contains("203.0.113.7"));
    }
}

#[test]
fn http_callback_needs_a_pe_an_ip_result_and_a_prompt_binary_reply() {
    for case in [
        "html",
        "plain",
        "ordinary web",
        "wrong address",
        "truncated",
        "same server",
        "no PE",
        "late POST",
        "late reply",
        "error",
        "normal HTML",
        "old download",
    ] {
        let mut input = if case == "no PE" {
            header()
        } else {
            downloaded_pe()
        };
        let ip_service = ([203, 0, 113, 9], 8080);
        let peer = if case == "same server" {
            (SERVER, 8080)
        } else {
            ([203, 0, 113, 10], 8889)
        };
        let start = if case == "old download" { 120 } else { 2 };
        tcp_data(
            &mut input,
            start,
            1,
            49000,
            ip_service,
            false,
            b"GET / HTTP/1.1\r\nHost: reflect.test\r\n\r\n",
        );
        let (mime, result) = match case {
            "plain" => ("plain", "Your IP: 2001:db8::7"),
            "ordinary web" => ("html", "<body>Server IP: 192.0.2.77</body>"),
            "wrong address" => ("html", "<body>Your IP: 192.0.2.777</body>"),
            _ => (
                "html",
                "<html><BODY>Current IP Address: 192.0.2.77</BODY></html>",
            ),
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/{mime}\r\nContent-Length: {}\r\n\r\n{result}",
            result.len() + usize::from(case == "truncated")
        );
        tcp_data(
            &mut input,
            start + 1,
            1,
            49000,
            ip_service,
            true,
            response.as_bytes(),
        );
        let t = start + if case == "late POST" { 12 } else { 2 };
        tcp_data(
            &mut input,
            t,
            1,
            49001,
            peer,
            false,
            b"POST /sync HTTP/1.1\r\nHost: service.test\r\nContent-Length: 2\r\n\r\nok",
        );
        let status = if case == "error" { 404 } else { 200 };
        let mut reply = format!(
            "HTTP/1.1 {status} Reply\r\nContent-Type: text/html\r\nContent-Length: 128\r\n\r\n"
        )
        .into_bytes();
        reply.extend([if case == "normal HTML" { b'x' } else { 1 }; 128]);
        tcp_data(
            &mut input,
            t + if case == "late reply" { 11 } else { 1 },
            1,
            49001,
            peer,
            true,
            &reply,
        );
        let data = analyze(&input[..]).unwrap();
        let hit = data
            .findings
            .iter()
            .find(|f| matches!(f.rule, Rule::PeHttpCallback));
        assert_eq!(hit.is_some(), matches!(case, "html" | "plain"), "{case}");
        if let Some(hit) = hit {
            assert!(hit.priority());
            assert_eq!(hit.filter(), "frame.number in {1, 2, 3, 4, 5, 6}");
            assert!(
                !data
                    .findings
                    .iter()
                    .any(|f| matches!(f.rule, Rule::IpLookupThenContact { .. }))
            );
        }
        let mut output = Vec::new();
        report::write_summary(&mut output, &data).unwrap();
        report::write_html(&mut output, &data, false).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(!output.contains("192.0.2.77") && !output.contains("2001:db8::7"));
    }
}

#[test]
fn groups_only_distinct_failed_dns_names_in_a_minute() {
    let mut input = header();
    for i in 0u8..13 {
        let mut dns = b"\0\x10\x81\x83\0\x01\0\0\0\0\0\0\x01a\x04test\0\0\x01\0\x01".to_vec();
        dns[13] += i.saturating_sub(1);
        let mut frame = Vec::new();
        PacketBuilder::ethernet2([2; 6], [4; 6])
            .ipv4(SERVER, CLIENT, 64)
            .udp(53, 40000)
            .write(&mut frame, &dns)
            .unwrap();
        append(&mut input, u32::from(i), 0, &frame);
        if i == 11 {
            assert!(analyze(input.as_slice()).unwrap().findings.is_empty());
        }
    }
    let data = analyze(input.as_slice()).unwrap();
    assert_eq!(data.findings.len(), 1);
    assert!(matches!(
        data.findings[0].rule,
        beacontrail::Rule::NameFailures
    ));
    assert_eq!(data.findings[0].evidence().len(), 12);
    assert_eq!(data.activity[0].message.detail(), "a.test · NXDOMAIN");
}

#[test]
fn watchlist_matches_only_exact_names_and_includes_packets_beyond_preview() {
    use beacontrail::{Rule, Watchlist, analyze_with_watchlist};
    let mut input = header();
    let packet = background_packet();
    for i in 0..10_000 {
        append(&mut input, i, 0, &packet);
    }
    http_packet(
        &mut input,
        10_000,
        1,
        b"GET / HTTP/1.1\r\nHost: Sub.Files.test:8080\r\n\r\n",
    );
    http_packet(
        &mut input,
        10_001,
        2,
        b"GET / HTTP/1.1\r\nHost: FILES.TEST.:8080\r\n\r\n",
    );
    let list =
        Watchlist::read(b"# lab\nFILES.test.\nfiles.test\n198.51.100.20\nunused.test\n".as_slice())
            .unwrap();
    let data = analyze_with_watchlist(input.as_slice(), list).unwrap();
    assert_eq!(data.stats.indicators, 3);
    assert_eq!(data.findings.len(), 2);
    assert_eq!(data.findings[0].first().frame, 10_001);
    assert!(matches!(
        data.findings[0].rule,
        Rule::Watchlist { count: 2, .. }
    ));
    assert_eq!(data.findings[1].first().frame, 10_002);
    assert_eq!(
        data.findings[1].measurement(),
        "1 matching frame · files.test"
    );
    assert_eq!(data.activity_index(data.findings[1].first()), Some(1));
    let mut html = Vec::new();
    report::write_html(&mut html, &data, false).unwrap();
    let html = String::from_utf8(html).unwrap();
    assert!(html.contains("3 indicators checked") && !html.contains("unused.test"));
}

fn background_packet() -> Vec<u8> {
    let mut packet = Vec::new();
    PacketBuilder::ethernet2([2; 6], [4; 6])
        .ipv4(CLIENT, [192, 0, 2, 3], 64)
        .udp(1234, 123)
        .write(&mut packet, &[0; 128])
        .unwrap();
    packet
}

fn udp_windows(windows: u32, packets: u32, peer: [u8; 4]) -> Vec<u8> {
    let mut input = header();
    let mut packet = Vec::new();
    PacketBuilder::ethernet2([2; 6], [4; 6])
        .ipv4(CLIENT, peer, 64)
        .udp(32000, 12000)
        .write(&mut packet, b"private payload")
        .unwrap();
    for w in 0..windows {
        for i in 0..packets {
            append(&mut input, w * 7200, i, &packet);
        }
    }
    input
}

fn train(input: &[u8]) -> Baseline {
    let mut trainer = Trainer::default();
    trainer.add(input).unwrap();
    trainer.fit().unwrap()
}

#[test]
fn learned_normal_changes_the_verdict_for_identical_packets() {
    let quiet = train(&udp_windows(20, 5, SERVER));
    let busy = train(&udp_windows(20, 200, SERVER));
    assert_eq!(quiet.counts(), [20, 0, 20]);
    let unknown = [203, 0, 113, 75];
    let sample = udp_windows(1, 200, unknown);
    let score = |model: &Baseline, pcap: &[u8]| {
        analyze_with_model(pcap, Default::default(), Some(model)).unwrap()
    };
    assert!(analyze(&sample[..]).unwrap().findings.is_empty());
    assert_eq!(score(&busy, &sample).stats.ml.unwrap().outliers, 0);
    let data = score(&quiet, &sample);
    assert_eq!(data.stats.ml.as_ref().unwrap().scored, [1, 0, 1]);
    assert_eq!(data.findings.len(), 2);
    assert!(data.findings.iter().all(|f| matches!(f.rule,
        Rule::Anomaly { distance, cutoff, .. } if distance > cutoff)));
    assert_eq!(data.findings[0].evidence().len(), 8);
    assert_eq!(
        score(&quiet, &udp_windows(1, 5, unknown))
            .stats
            .ml
            .unwrap()
            .outliers,
        0
    );
    assert_eq!(score(&quiet, &header()).stats.ml.unwrap().scored, [0; 3]);
    let mut saved = Vec::new();
    quiet.write(&mut saved).unwrap();
    assert!(!String::from_utf8_lossy(&saved).contains("private"));
    let loaded = Baseline::read(&saved[..]).unwrap();
    let replay = score(&loaded, &sample);
    assert_eq!(data.findings[0].threshold(), replay.findings[0].threshold());
    assert_eq!(data.findings[0].filter(), replay.findings[0].filter());
}

#[test]
fn bundled_ml_matches_the_shipped_model_and_rejects_conflicting_options() -> io::Result<()> {
    let run = |options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_beacontrail"))
            .args(["--demo", "--summary"])
            .args(options)
            .output()
    };
    let bundled = run(&["--ml"])?;
    assert!(bundled.status.success());
    assert_eq!(
        bundled.stdout,
        run(&["--model", "models/ctu-normal.btmodel"])?.stdout
    );
    let summary = String::from_utf8_lossy(&bundled.stdout);
    assert!(summary.contains("5-nearest neighbors"));
    assert!(summary.contains("ML · Possible scan activity"));
    assert!(summary.contains("Possible port scan"));
    for invalid in [
        &["--ml", "--ml"][..],
        &["--ml", "--model", "missing"],
        &["--model", "missing", "--ml"],
    ] {
        assert_eq!(run(invalid)?.status.code(), Some(2));
    }
    Ok(())
}

#[test]
fn ml_raw_ip_counts_icmp_and_fragments_only_in_host_windows() {
    let model = train(&udp_windows(20, 5, SERVER));
    let mut packet = Vec::new();
    PacketBuilder::ipv4(CLIENT, SERVER, 64)
        .icmpv4_echo_request(1, 2)
        .write(&mut packet, &[0; 32])
        .unwrap();
    for (flags, title) in [
        (0, "ML · Unusual ICMP activity"),
        (0x20, "ML · Unusual IP fragmentation"),
    ] {
        let mut input = header();
        input[20] = 101; // LINKTYPE_RAW
        packet[6] = flags;
        for i in 0..250 {
            append(&mut input, i, 0, &packet);
        }
        let data = analyze_with_model(&input[..], Default::default(), Some(&model)).unwrap();
        assert!(data.stats.raw_ip);
        assert_eq!(data.stats.ml.as_ref().unwrap().scored, [1, 0, 0]);
        assert_eq!(data.stats.icmp, if flags == 0 { 250 } else { 0 });
        assert_eq!(data.stats.fragments, 250 - data.stats.icmp);
        assert_eq!(data.conversations.is_empty(), flags != 0);
        assert_eq!(data.findings.len(), 1);
        let hit = &data.findings[0];
        assert_eq!(hit.title(), title);
        assert_eq!(hit.evidence().last().unwrap().packet.frame, 250);
        assert!(!hit.first().endpoints().0.contains(':'));
    }
}

#[test]
fn model_cli_preserves_inputs_and_rejects_bad_training_or_models() -> io::Result<()> {
    let dir = std::env::temp_dir().join(format!("beacontrail-ml-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let pcap = dir.join("normal.pcap");
    let model = dir.join("local.btmodel");
    let page = dir.join("review.html");
    let cli = || Command::new(env!("CARGO_BIN_EXE_beacontrail"));
    let fit = || cli().arg("--train").args([&model, &pcap]).output();
    fs::write(&pcap, udp_windows(19, 5, SERVER))?;
    assert!(!fit()?.status.success() && !model.exists());
    fs::write(&pcap, udp_windows(20, 5, SERVER))?;
    assert!(fit()?.status.success());
    let original = fs::read(&model)?;
    assert!(!fit()?.status.success());
    let run = || {
        cli()
            .arg("--demo")
            .arg("--model")
            .arg(&model)
            .arg("--html")
            .arg(&page)
            .output()
    };
    let result = run()?;
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    let html = fs::read_to_string(&page)?;
    for part in [
        "Training 20 / 0 / 20",
        "learned cutoff",
        "Possible port scan",
        "nearest normal average",
    ] {
        assert!(text.contains(part) && html.contains(part), "{part}");
    }
    assert_eq!(fs::read(&model)?, original);
    fs::remove_file(&page)?;
    let mut invalid: serde_json::Value = serde_json::from_slice(&original)?;
    invalid[1][2][0][7] = 101.into();
    fs::write(&model, serde_json::to_vec(&invalid)?)?;
    assert!(!run()?.status.success() && !page.exists());
    assert!(Baseline::read(&b"{}"[..]).is_err());
    assert!(Baseline::read(io::repeat(0)).is_err());
    fs::remove_file(model)?;
    fs::remove_file(pcap)?;
    fs::remove_dir(dir)
}

#[test]
fn ml_uploads_require_a_matched_connection_and_exclude_server_data() {
    let mut normal = header();
    for w in 0..20 {
        for i in 0..6 {
            tcp_data(
                &mut normal,
                w * 1800 + i,
                i * 512,
                40000,
                (SERVER, 443),
                false,
                &[0; 512],
            );
        }
    }
    let baseline = train(&normal);
    for (matched, reverse) in [(true, false), (true, true), (false, false)] {
        let mut pcap = header();
        let mut syn = Vec::new();
        PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4(CLIENT, SERVER, 64)
            .tcp(40000, 443, 10, 8192)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        append(&mut pcap, 0, 0, &syn);
        if matched {
            let mut reply = Vec::new();
            PacketBuilder::ethernet2([2; 6], [1; 6])
                .ipv4(SERVER, CLIENT, 64)
                .tcp(443, 40000, 10, 8192)
                .syn()
                .ack(11)
                .write(&mut reply, &[])
                .unwrap();
            append(&mut pcap, 0, 5, &reply);
        }
        for i in 0..6 {
            tcp_data(
                &mut pcap,
                i + 1,
                11 + i * 512,
                40000,
                (SERVER, 443),
                reverse,
                &[0; 512],
            );
        }
        let data = analyze_with_model(&pcap[..], Default::default(), Some(&baseline)).unwrap();
        let upload = data
            .findings
            .iter()
            .find(|f| f.title() == "ML · Unusual upload volume");
        assert_eq!(upload.is_some(), matched && !reverse);
        if let Some(hit) = upload {
            assert!(hit.measurement().contains("3072"));
            assert_eq!(hit.filter(), "frame.number in {3, 4, 5, 6, 7, 8}");
        }
    }
}

#[test]
fn ml_distinguishes_two_way_checkins_from_periodic_probes() {
    let mut normal = header();
    for w in 0..20 {
        for i in 0..6 {
            tcp_data(
                &mut normal,
                1800 * w + i,
                i * 4,
                40000,
                (SERVER, 9000),
                false,
                b"data",
            );
        }
    }
    let model = train(&normal);
    assert_eq!(model.counts(), [20, 20, 0]);
    for (replies, expected) in [(0, false), (4, false), (6, true)] {
        let mut pcap = header();
        for i in 0..6u16 {
            let port = 45000 + i;
            let t = u32::from(i) * 45;
            let mut syn = Vec::new();
            let mut ack = Vec::new();
            PacketBuilder::ethernet2([1; 6], [2; 6])
                .ipv4(CLIENT, SERVER, 64)
                .tcp(port, 443, 10, 8192)
                .syn()
                .write(&mut syn, &[])
                .unwrap();
            PacketBuilder::ethernet2([2; 6], [1; 6])
                .ipv4(SERVER, CLIENT, 64)
                .tcp(443, port, 20, 8192)
                .syn()
                .ack(11)
                .write(&mut ack, &[])
                .unwrap();
            append(&mut pcap, t, 0, &syn);
            append(&mut pcap, t, 100, &ack);
            tcp_data(&mut pcap, t + 1, 11, port, (SERVER, 443), false, b"ping");
            if i < replies {
                tcp_data(&mut pcap, t + 2, 21, port, (SERVER, 443), true, b"reply");
            }
        }
        let a = analyze_with_model(&pcap[..], Default::default(), Some(&model)).unwrap();
        assert!(a.stats.ml.unwrap().outliers > 0);
        assert_eq!(
            a.findings
                .iter()
                .any(|f| f.title() == "ML · Possible C2 check-ins"),
            expected
        );
    }
}

#[test]
fn ml_udp_polling_requires_replies_and_uses_original_frames_after_preview() {
    let model = train(&udp_windows(20, 5, SERVER));
    for replies in [false, true] {
        let mut input = header();
        let background = background_packet();
        for i in 0..10_000 {
            append(&mut input, 0, i, &background);
        }
        for i in 0..4u16 {
            let mut request = Vec::new();
            let mut reply = Vec::new();
            let port = 30000 + i;
            let time = 100 + 200 * u32::from(i);
            PacketBuilder::ethernet2([1; 6], [2; 6])
                .ipv4(CLIENT, SERVER, 64)
                .udp(port, 8080)
                .write(&mut request, b"ask")
                .unwrap();
            append(&mut input, time, 0, &request);
            if replies {
                PacketBuilder::ethernet2([2; 6], [1; 6])
                    .ipv4(SERVER, CLIENT, 64)
                    .udp(8080, port)
                    .write(&mut reply, b"response")
                    .unwrap();
                append(&mut input, time, 2000, &reply);
            }
        }
        let data = analyze_with_model(&input[..], Default::default(), Some(&model)).unwrap();
        let hit = data
            .findings
            .iter()
            .find(|f| f.title() == "ML · Possible C2 check-ins");
        assert_eq!(hit.is_some(), replies);
        if let Some(hit) = hit {
            assert_eq!(hit.filter(), "frame.number in {10001, 10003, 10005, 10007}");
        }
    }
}

#[test]
fn watchlist_cli_validates_entries_and_matches_dns() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("beacontrail-list-{}.txt", std::process::id()));
    let mut file = fs::File::create_new(&path)?;
    io::Write::write_all(&mut file, b"STATUS.test\n")?;
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_beacontrail"))
            .args(["--demo", "--summary", "--watchlist"])
            .arg(&path)
            .output()
    };
    let good = run()?;
    assert!(good.status.success());
    let text = String::from_utf8(good.stdout).unwrap();
    assert!(text.contains("Local watchlist match") && text.contains("frame.number in {4}"));
    io::Write::write_all(&mut file, b"https://bad.test/path\n")?;
    let bad = run()?;
    assert!(!bad.status.success());
    assert!(String::from_utf8(bad.stderr).unwrap().contains("line 2"));
    fs::remove_file(path)?;
    Ok(())
}

#[test]
fn tls_burst_needs_four_independent_unnamed_connections() {
    for (port, name, times, reuse, expected) in [
        (8043, "", [0, 3, 9, 30], false, true),
        (443, "", [0, 3, 9, 30], false, false),
        (8043, "sync.test", [0, 3, 9, 30], false, false),
        (8043, "", [0, 3, 9, 31], false, false),
        (8043, "", [0, 0, 1, 1], false, false),
        (8043, "", [0, 3, 9, 30], true, false),
    ] {
        let mut input = header();
        for (i, time) in times.into_iter().enumerate() {
            let source = if reuse { 40000 } else { 40000 + i as u16 };
            tcp_data(
                &mut input,
                time,
                i as u32,
                source,
                (SERVER, port),
                false,
                &hello(name),
            );
        }
        let data = analyze(&input[..]).unwrap();
        assert_eq!(
            data.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::TlsBurst)),
            expected
        );
        if !name.is_empty() {
            assert!(
                data.coverage_note()
                    .contains("4 TLS ClientHellos to sync.test")
            );
        }
    }
}

#[test]
fn tls_polling_accepts_only_one_double_gap_with_consistent_neighbors() {
    for (times, expected) in [
        ([0, 100, 300, 400, 500, 600], true),
        ([0, 100, 300, 500, 600, 700], false),
        ([0, 100, 350, 450, 550, 650], false),
        ([0, 10, 30, 40, 50, 60], false),
    ] {
        let mut input = header();
        for (i, time) in times.into_iter().enumerate() {
            tcp_data(
                &mut input,
                time,
                1,
                40000 + i as u16,
                (SERVER, 443),
                false,
                &hello(""),
            );
        }
        let data = analyze(&input[..]).unwrap();
        assert_eq!(
            data.findings.iter().any(|h| matches!(
                h.rule,
                Rule::TlsDoubleGap {
                    median: 100.0,
                    long: 200.0
                }
            )),
            expected
        );
    }
}

#[test]
fn recurring_tls_bursts_require_one_service_name_and_distinct_ports() {
    for (last, name, reuse, expected) in [
        (900, "one.test", false, true),
        (900, "two.test", false, false),
        (900, "one.test", true, false),
        (1400, "one.test", false, false),
    ] {
        let mut input = header();
        for (i, t) in [0, 300, 600, last].into_iter().enumerate() {
            for j in 0..2 {
                let port = 40000 + i as u16 * 2 + if reuse { 0 } else { j };
                let data = hello(if i == 3 { name } else { "one.test" });
                tcp_data(
                    &mut input,
                    t + u32::from(j),
                    u32::from(j),
                    port,
                    (SERVER, 443),
                    false,
                    &data,
                );
            }
        }
        let data = analyze(&input[..]).unwrap();
        assert_eq!(data.findings.len(), usize::from(expected));
        if expected {
            assert!(matches!(
                data.findings[0].rule,
                Rule::TlsRounds {
                    mean: 300.0,
                    cv: 0.0
                }
            ));
            assert_eq!(data.findings[0].evidence().len(), 8);
        }
    }
}

#[test]
fn tls_control_records_do_not_count_as_application_reconnects() {
    let mut input = header();
    for i in 0..4u16 {
        let time = u32::from(i) * 30;
        tcp_data(
            &mut input,
            time,
            1,
            40000 + i,
            (SERVER, 443),
            false,
            &[22, 3, 3, 0, 1, 16],
        );
        tcp_data(
            &mut input,
            time + 1,
            1,
            40000 + i,
            (SERVER, 443),
            true,
            &[20, 3, 3, 0, 1, 1],
        );
    }
    assert!(analyze(&input[..]).unwrap().findings.is_empty());
}

#[test]
fn direct_post_link_requires_a_pe_matching_ip_and_reply() {
    for (host, reply, valid, expected) in [
        ("203.0.113.2:8080", Some(122), true, true),
        ("203.0.113.2:8080", Some(123), true, false),
        ("203.0.113.2:8080", None, true, false),
        ("203.0.113.2:8080", Some(7), false, false),
        ("203.0.113.3:8080", Some(7), true, false),
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            1,
            1,
            b"GET /a.exe HTTP/1.1\r\nHost: files.test\r\n\r\n",
        );
        let mut pe = pe_response();
        if !valid {
            pe.pop();
        }
        http_packet(&mut input, 2, 1, &pe);
        let peer = ([203, 0, 113, 2], 8080);
        let post = format!("POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 3\r\n\r\nabc");
        tcp_data(&mut input, 6, 1, 40001, peer, false, post.as_bytes());
        if let Some(t) = reply {
            tcp_data(
                &mut input,
                t,
                1,
                40001,
                peer,
                true,
                b"HTTP/1.1 404 Missing\r\n\r\n",
            );
        }
        let a = analyze(&input[..]).unwrap();
        let link = a
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::PeThenPost));
        assert_eq!(link.is_some(), expected);
        if let Some(hit) = link {
            assert!(hit.priority());
            assert_eq!(hit.filter(), "frame.number in {1, 2, 3, 4}");
            assert!(a.detail(hit, &hit.evidence()[3]).starts_with("404"));
        }
    }
}

#[test]
fn repeated_uploads_need_both_distinct_names_and_addresses() {
    for (domain, address, size, time, expected) in [
        (4, 4, 65536, 300, true),
        (3, 4, 65536, 300, false),
        (4, 3, 65536, 300, false),
        (4, 4, 65537, 300, false),
        (4, 4, 65536, 301, false),
    ] {
        let mut input = header();
        for i in 1..=4 {
            let (host, ip, n, t) = if i == 4 {
                (domain, address, size, time)
            } else {
                (i, i, 65536, 0)
            };
            let post = format!(
                "POST /upload HTTP/1.1\r\nHost: {host}.test\r\nContent-Length: {n}\r\n\r\n"
            );
            tcp_data(
                &mut input,
                t,
                1,
                40000 + u16::from(i),
                ([203, 0, 113, ip], 80),
                false,
                post.as_bytes(),
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::RepeatedUpload { size: 65536 })),
            expected
        );
    }
}

#[test]
fn mining_assignment_matches_rpc_id_and_never_displays_login_or_job() {
    let login =
        br#"{"jsonrpc":"2.0","id":7,"method":"login","params":{"login":"PRIVATE_ACCOUNT"}}"#;
    let job = r#"{"jsonrpc":"2.0","id":7,"result":{"status":"OK","job":{"blob":"aabb","target":"0102","job_id":"PRIVATE_JOB"}}}"#;
    for (response, expected) in [
        (job.to_owned(), true),
        (job.replace('7', "8"), false),
        (job.replace("0102", "zz"), false),
        (job.replace("OK", "FAIL"), false),
        ("{".into(), false),
    ] {
        let mut input = header();
        tcp_data(&mut input, 1, 1, 40000, (SERVER, 7777), false, login);
        tcp_data(
            &mut input,
            2,
            1,
            40000,
            (SERVER, 7777),
            true,
            response.as_bytes(),
        );
        let a = analyze(&input[..]).unwrap();
        assert_eq!(a.findings.len(), usize::from(expected));
        if expected {
            assert!(matches!(a.findings[0].rule, Rule::MiningJob));
            let mut out = Vec::new();
            report::write_html(&mut out, &a, false).unwrap();
            report::write_summary(&mut out, &a).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("Mining job reply") && !text.contains("PRIVATE_"));
        }
    }
}

#[test]
fn zip_detection_uses_only_a_complete_first_entry_name() {
    for (name, extra, expected) in [
        ("private.JS", 0, true),
        ("private.txt", 0, false),
        ("private.js", 4, false),
        ("private.js.txt", 0, false),
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            1,
            1,
            b"GET /a.zip HTTP/1.1\r\nHost: files.test\r\n\r\n",
        );
        let mut zip = b"PK\x03\x04".to_vec();
        zip.resize(30, 0);
        zip[26] = name.len() as u8;
        zip[28] = extra;
        zip.extend(name.as_bytes());
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\n\r\n".to_vec();
        response.extend(zip);
        http_packet(&mut input, 2, 1, &response);
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings.iter().any(|h| matches!(
                h.rule,
                Rule::Download {
                    kind: FileKind::ZippedScript,
                    ..
                }
            )),
            expected
        );
        assert!(!a.activity[1].message.detail().contains("private"));
    }
}

#[test]
fn short_tls_run_requires_a_recent_pe_and_tight_intervals() {
    let other = [203, 0, 113, 9];
    for (valid, peer, times, expected) in [
        (true, other, [20, 220, 420, 620], true),
        (false, other, [20, 220, 420, 620], false),
        (true, SERVER, [20, 220, 420, 620], false),
        (true, other, [20, 220, 420, 700], false),
        (true, other, [20, 50, 80, 110], false),
        (true, other, [3003, 3203, 3403, 3603], false),
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            1,
            1,
            b"GET /file HTTP/1.1\r\nHost: files.test\r\n\r\n",
        );
        let mut pe = pe_response();
        if !valid {
            pe.pop();
        }
        http_packet(&mut input, 2, 1, &pe);
        for (i, t) in times.into_iter().enumerate() {
            tcp_data(
                &mut input,
                t,
                1,
                40010 + i as u16,
                (peer, 443),
                false,
                &hello(""),
            );
        }
        let data = analyze(&input[..]).unwrap();
        let linked = data
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::PeThenTls { .. }));
        assert_eq!(linked.is_some(), expected);
        if let Some(hit) = linked {
            assert_eq!(hit.filter(), "frame.number in {1, 2, 3, 4, 5, 6}");
        }
    }
}

#[test]
fn short_polling_needs_context_matching_sizes_and_regular_gaps() {
    for (host, prior, last, bytes, expected) in [
        ("198.51.100.20", None, 180, 11, true),
        ("api.test", Some(300), 180, 11, true),
        ("api.test", Some(301), 180, 11, false),
        ("api.test", None, 180, 11, false),
        ("198.51.100.20", None, 210, 11, false),
        ("198.51.100.20", None, 180, 12, false),
    ] {
        let mut input = header();
        if let Some(age) = prior {
            http_packet(&mut input, 310 - age, 1, b"POST /task HTTP/1.1\r\nHost: api.test\r\nContent-Type: application/octet-stream\r\nContent-Length: 29\r\n\r\n");
        }
        for (i, t) in [0, 60, 120, last].into_iter().enumerate() {
            let size = if i == 3 { bytes } else { 11 };
            let req =
                format!("POST /task HTTP/1.1\r\nHost: {host}\r\nContent-Length: {size}\r\n\r\n");
            http_packet(&mut input, 310 + t, 400 + i as u32 * 100, req.as_bytes());
            http_packet(&mut input, 311 + t, 400 + i as u32 * 100, req.as_bytes());
        }
        let data = analyze(&input[..]).unwrap();
        let hit = data
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::PostPolling { size: 11, .. }));
        assert_eq!(hit.is_some(), expected);
        if let Some(hit) = hit {
            assert_eq!(hit.evidence().len(), 4 + usize::from(prior.is_some()));
            assert!(hit.measurement().contains("60.00 s"));
        }
    }
}

#[test]
fn post_rotation_and_bursts_require_matching_successful_exchanges() {
    for (rotate, peers, ports, last, status, expected) in [
        (true, 6, 6, 59, 200, true),
        (true, 5, 6, 59, 200, false),
        (true, 6, 6, 60, 200, false),
        (true, 6, 6, 59, 500, false),
        (false, 1, 3, 9, 200, true),
        (false, 1, 2, 9, 200, false),
        (false, 1, 3, 10, 200, false),
        (false, 1, 3, 9, 500, false),
    ] {
        let mut input = header();
        let count = if rotate { 6 } else { 8 };
        for i in 0..count {
            let end = i + 1 == count;
            let t = if end {
                last
            } else {
                u32::from(i) * if rotate { 2 } else { 1 }
            };
            let peer = ([203, 0, 113, 1 + i % peers], 80);
            let port = 40000 + u16::from(i % ports);
            let seq = 1000 * u32::from(i);
            let post =
                b"POST /update HTTP/1.1\r\nHost: uploads.test\r\nContent-Length: 1054\r\n\r\n";
            let reply = format!("HTTP/1.1 {} Reply\r\n\r\n", if end { status } else { 200 });
            tcp_data(&mut input, t, seq, port, peer, false, post);
            tcp_data(&mut input, t, seq, port, peer, false, post);
            tcp_data(
                &mut input,
                t,
                seq,
                port,
                peer,
                true,
                b"HTTP/1.1 100 Continue\r\n\r\n",
            );
            tcp_data(
                &mut input,
                t + 1,
                seq + 25,
                port,
                peer,
                true,
                reply.as_bytes(),
            );
        }
        let data = analyze(&input[..]).unwrap();
        let hit = data
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::PostRotation { .. } | Rule::PostBurst { .. }));
        assert_eq!(hit.is_some(), expected);
        if let Some(hit) = hit {
            assert_eq!(matches!(hit.rule, Rule::PostRotation { .. }), rotate);
            assert_eq!(hit.evidence().len(), 2 * usize::from(count));
            assert!(
                hit.evidence()
                    .windows(2)
                    .all(|w| w[0].packet.time <= w[1].packet.time)
            );
            let mut html = Vec::new();
            report::write_html(&mut html, &data, false).unwrap();
            assert!(String::from_utf8(html).unwrap().contains(&hit.filter()));
        }
    }
}

#[test]
fn three_tls_rounds_need_a_recent_pe_from_a_different_server() {
    let other = [203, 0, 113, 7];
    for (valid, ip, last, expected) in [
        (true, other, 620, true),
        (false, other, 620, false),
        (true, SERVER, 620, false),
        (true, other, 690, false),
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            1,
            1,
            b"GET /item HTTP/1.1\r\nHost: file.test\r\n\r\n",
        );
        let mut response = pe_response();
        if !valid {
            response.pop();
        }
        http_packet(&mut input, 2, 1, &response);
        for (i, t) in [20, 21, 320, 321, last, last + 1].into_iter().enumerate() {
            tcp_data(
                &mut input,
                t,
                1,
                40010 + i as u16,
                (ip, 443),
                false,
                &hello("sync.test"),
            );
        }
        let data = analyze(&input[..]).unwrap();
        let hit = data
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::PeThenRounds { .. }));
        assert_eq!(hit.is_some(), expected);
        if let Some(hit) = hit {
            assert_eq!(hit.filter(), "frame.number in {1, 2, 3, 4, 5, 6, 7, 8}");
        }
    }
}

#[test]
fn archive_chain_needs_matching_metadata_then_an_untyped_response() {
    for (mime, host, t, length, expected) in [
        ("application/zip", 7, 122, 262144, true),
        ("application/zip", 7, 123, 262144, false),
        ("application/zip", 7, 122, 262143, false),
        ("text/plain", 7, 122, 262144, false),
        ("application/zip", 20, 122, 262144, false),
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            1,
            1,
            b"GET /sample.zip HTTP/1.1\r\nHost: one.test\r\n\r\n",
        );
        let res = format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: 200\r\n\r\n");
        http_packet(&mut input, 2, 1, res.as_bytes());
        let peer = ([198, 51, 100, host], 80);
        let res = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
        tcp_data(
            &mut input,
            t - 1,
            1,
            40001,
            peer,
            false,
            b"GET /item HTTP/1.1\r\nHost: two.test\r\n\r\n",
        );
        tcp_data(&mut input, t, 1, 40001, peer, true, res.as_bytes());
        let data = analyze(&input[..]).unwrap();
        assert_eq!(
            data.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::ArchiveChain)),
            expected
        );
    }
}

#[test]
fn isolated_web_events_point_to_frames_without_raising_alerts() {
    for (request, note) in [
        ("GET", "Frame #2 · HTTP 302 redirect"),
        ("POST", "Frame #1 · POST to example.test"),
    ] {
        let mut input = header();
        let req = format!("{request} /item?secret HTTP/1.1\r\nHost: example.test\r\n\r\n");
        http_packet(&mut input, 1, 1, req.as_bytes());
        http_packet(&mut input, 2, 1, b"HTTP/1.1 302 Found\r\n\r\n");
        let data = analyze(&input[..]).unwrap();
        assert!(data.findings.is_empty());
        assert!(data.coverage_note().starts_with(note));
        let mut summary = Vec::new();
        report::write_summary(&mut summary, &data).unwrap();
        let text = String::from_utf8(summary).unwrap();
        assert!(text.contains(note) && !text.contains("secret"));
    }
}

#[test]
fn tls_rounds_allow_longer_bursts_without_losing_interleaved_short_rounds() {
    for (offsets, extra, hit) in [
        (&[0, 6, 12][..], false, true),
        (&[0, 10, 20, 30], false, true),
        (&[0, 10, 20, 30, 31], false, false),
        (&[0, 1], true, true),
    ] {
        let mut input = header();
        let mut port = 40000;
        for t in [0, 300, 600, 900] {
            for &offset in offsets {
                tcp_data(
                    &mut input,
                    t + offset,
                    1,
                    port,
                    (SERVER, 443),
                    false,
                    &hello("sync.test"),
                );
                port += 1;
            }
            if extra && t == 300 {
                for offset in [150, 156, 162] {
                    tcp_data(
                        &mut input,
                        t + offset,
                        1,
                        port,
                        (SERVER, 443),
                        false,
                        &hello("sync.test"),
                    );
                    port += 1;
                }
            }
        }
        let data = analyze(&input[..]).unwrap();
        assert_eq!(
            data.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::TlsRounds { mean: 300.0, .. })),
            hit
        );
    }
}

#[test]
fn repeated_tls_cycles_need_order_timing_new_ports_and_no_sni() {
    for (variation, expected) in [
        ("three rounds", true),
        ("reordered", false),
        ("late", false),
        ("named", false),
        ("reused port", false),
        ("all standard", false),
    ] {
        let mut input = header();
        for i in 0..9u16 {
            let j = if i == 8 && variation == "reordered" {
                0
            } else {
                i % 3
            };
            let service = if j == 1 && variation != "all standard" {
                8443
            } else {
                443
            };
            let peer = ([203, 0, 113, 10 + j as u8], service);
            let port = if variation == "reused port" {
                40000
            } else {
                40000 + i
            };
            let t = u32::from(i) * 100 + if i == 8 && variation == "late" { 60 } else { 0 };
            let name = if i == 8 && variation == "named" {
                "host.test"
            } else {
                ""
            };
            tcp_data(&mut input, t, u32::from(i), port, peer, false, &hello(name));
        }
        let data = analyze(&input[..]).unwrap();
        let cycle = data
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::TlsCycle { peers: 3, .. }));
        assert_eq!(cycle.is_some(), expected, "{variation}");
        if let Some(hit) = cycle {
            assert_eq!(hit.evidence().len(), 9);
            assert!(hit.measurement().contains("300.00 s"));
        }
    }
}

#[test]
fn changing_tls_names_need_distinct_hosts_a_high_port_and_matching_lengths() {
    for (variation, expected) in [
        ("rotating", true),
        ("different suffix", true),
        ("same label", false),
        ("standard", false),
        ("same name", false),
        ("same IP", false),
        ("late", false),
        ("different length", false),
        ("ordinary", false),
    ] {
        let mut input = header();
        for i in 0..3u8 {
            let id = if variation == "same name" { 0 } else { i };
            let name = if variation == "ordinary" {
                format!("www.example{id}.com")
            } else if variation == "different suffix" {
                format!("edge.abcd{}efghijk.test", id + 2)
            } else if variation == "same label" {
                format!("edge{id}.abcd2efghijk.test")
            } else {
                format!("www.abcd{}efghijk.com", id + 2)
            };
            let mut payload = hello(&name);
            if i == 2 && variation == "different length" {
                payload.push(0);
            }
            let ip = if variation == "same IP" {
                SERVER
            } else {
                [203, 0, 113, 10 + i]
            };
            let port = if i == 0 && variation != "standard" {
                9001
            } else {
                443
            };
            let time = u32::from(i) * 15 + u32::from(i == 2 && variation == "late");
            tcp_data(
                &mut input,
                time,
                1,
                40000 + u16::from(i),
                (ip, port),
                false,
                &payload,
            );
        }
        let data = analyze(&input[..]).unwrap();
        assert_eq!(
            data.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::ChangingSni)),
            expected,
            "{variation}"
        );
    }
}

#[test]
fn many_distinct_generated_tls_names_do_not_require_a_high_port() {
    let mut input = header();
    for i in 0..8u8 {
        let name = format!("edge.abcdefghij{}{}.example", 2 + i / 6, 2 + i % 6);
        tcp_data(
            &mut input,
            u32::from(i),
            1,
            42000 + u16::from(i),
            ([203, 0, 113, 10 + i], 443),
            false,
            &hello(&name),
        );
        if i == 6 {
            assert!(analyze(&input[..]).unwrap().findings.is_empty());
        }
    }
    let analysis = analyze(&input[..]).unwrap();
    let hit = &analysis.findings[0];
    assert!(matches!(hit.rule, Rule::ChangingSni));
    assert_eq!(hit.evidence().len(), 8);
    assert!(hit.route().contains("8 IPs") && !hit.threshold().contains("high port"));
}

#[test]
fn remote_access_needs_two_paired_exchanges_and_keeps_user_agent_private() {
    for (agent, port, status, time, expected) in [
        ("NetSupport Manager/1.3", 40000, 200, 9, true),
        ("NetSupport Manager/1.3", 40001, 200, 9, false),
        ("NetSupport Manager/1.3", 40000, 403, 9, false),
        ("NetSupport Manager/1.3", 40000, 200, 10, false),
        ("NetSupport Manager/1.3 secret", 40000, 200, 9, false),
        ("Browser/1.3", 40000, 200, 9, false),
    ] {
        let mut input = header();
        let request = format!(
            "POST /session HTTP/1.1\r\nHost: desk.test\r\nUser-Agent: {agent}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 6\r\n\r\nsecret"
        );
        for (t, source, code) in [(0, 40000, 200), (time, port, status)] {
            let reply = format!(
                "HTTP/1.1 {code} Reply\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 2\r\n\r\nok"
            );
            for _ in 0..2 {
                tcp_data(
                    &mut input,
                    t,
                    1 + t * 100,
                    source,
                    (SERVER, 8080),
                    false,
                    request.as_bytes(),
                );
            }
            tcp_data(
                &mut input,
                t + 1,
                1 + t * 100,
                source,
                (SERVER, 8080),
                true,
                reply.as_bytes(),
            );
        }
        let data = analyze(&input[..]).unwrap();
        assert_eq!(
            data.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::RemoteAccess)),
            expected
        );
        let mut html = Vec::new();
        report::write_html(&mut html, &data, false).unwrap();
        let html = String::from_utf8(html).unwrap();
        assert!(!html.contains("secret") && !html.contains(agent));
        assert_eq!(html.contains("frame.number in {1, 3, 4, 6}"), expected);
    }
}

#[test]
fn binary_posts_across_ips_distinguish_rotation_from_rejected_polling() {
    for (status, last, size, change_ip, change_name, rotation, polling) in [
        (200, 180, 7, true, false, true, false),
        (200, 180, 8, true, false, false, false),
        (200, 180, 7, false, false, false, false),
        (200, 180, 7, true, true, false, false),
        (404, 180, 7, true, false, false, true),
        (404, 205, 7, true, false, false, false),
        (404, 180, 7, true, true, false, false),
        (500, 180, 7, true, false, false, false),
    ] {
        let mut input = header();
        for (i, t) in [0, 60, 120, last].into_iter().enumerate() {
            let peer = if change_ip && i == 3 {
                ([203, 0, 113, 8], 80)
            } else {
                (SERVER, 80)
            };
            let name = if change_name && i == 3 {
                "other.test"
            } else {
                "sync.test"
            };
            let len = if i == 3 { size } else { 7 };
            let port = 40000 + i as u16;
            let req = format!(
                "POST /sync HTTP/1.1\r\nHost: {name}\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\n\r\n"
            );
            let reply = format!("HTTP/1.1 {status} Reply\r\n\r\n");
            tcp_data(&mut input, t, 1, port, peer, false, req.as_bytes());
            tcp_data(&mut input, t + 1, 1, port, peer, true, reply.as_bytes());
        }
        let data = analyze(&input[..]).unwrap();
        assert_eq!(
            data.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::BinaryRotation { size: 7 })
                    && h.filter() == "frame.number in {3, 4, 5, 6, 7, 8}"),
            rotation
        );
        assert_eq!(
            data.findings.iter().any(|h| matches!(
                h.rule,
                Rule::RejectedPolling {
                    status: 404,
                    mean: 60.0,
                    ..
                }
            ) && h.evidence().len() == 8),
            polling
        );
    }
}

#[test]
fn binary_channel_requires_two_contiguous_exchanges_and_valid_lengths() {
    for (port, length, seq, delay, expected) in [
        (443, 1, 114, 1, true),
        (443, 2, 114, 1, false),
        (443, 1, 115, 1, false),
        (443, 1, 114, 3, false),
        (80, 1, 114, 1, true),
        (28613, 1, 114, 1, true),
        (28613, 1, 115, 1, false),
    ] {
        let mut input = header();
        let mut send = |t, seq, reverse, bytes: &[u8]| {
            tcp_data(&mut input, t, seq, 40000, (SERVER, port), reverse, bytes);
        };
        send(0, 100, false, &[0, 255, 2, 0, 0, 0]);
        send(0, 106, false, b"xy");
        send(0, 106, false, b"xy");
        send(1, 10, true, &[0, 255, 1, 0, 0, 0, 4]);
        send(2, 108, false, &[0, 255, length, 0, 0, 0]);
        send(2, seq, false, b"x");
        send(2 + delay, 17, true, &[0, 255, 1, 0, 0, 0, 5]);
        let a = analyze(&input[..]).unwrap();
        assert_eq!(a.findings.len(), usize::from(expected));
        if expected {
            let hit = &a.findings[0];
            assert!(matches!(hit.rule, Rule::BinaryChannel) && hit.priority());
            assert!(hit.route().contains(&format!(":{port} ")));
            assert_eq!(hit.filter(), "frame.number in {1, 2, 4, 5, 6, 7}");
            assert_eq!(
                a.detail(hit, &hit.evidence()[4]),
                "Message body · 1 B payload"
            );
        }
    }
}

#[test]
fn tls_record_evidence_requires_one_name_unique_ports_and_complete_matching_records() {
    for (burst, variant) in [
        (false, "ok"),
        (true, "ok"),
        (false, "partial"),
        (false, "late"),
        (true, "name"),
        (true, "size"),
        (true, "port"),
        (true, "reverse"),
        (false, "jitter"),
    ] {
        let mut input = header();
        for i in 0..6u16 {
            let case = if i == 5 { variant } else { "" };
            let time = if burst {
                [0, 1, 300, 301, 390, 391][i as usize]
            } else if case == "jitter" {
                340
            } else {
                60 * u32::from(i)
            };
            let port = if case == "port" { 40000 } else { 40000 + i };
            let name = if case == "name" {
                "other.test"
            } else {
                "one.test"
            };
            let peer = (SERVER, 443);
            tcp_data(&mut input, time, 1, port, peer, false, &hello(name));
            let mut record = vec![23, 3, 3, 0, 16];
            record.extend_from_slice(b"SECRET_TLS_BYTES");
            if case == "partial" {
                record.pop();
            }
            if case == "size" {
                record[4] += 1;
                record.push(1);
            }
            let delay = if case == "late" { 6 } else { 2 };
            tcp_data(
                &mut input,
                time + delay,
                200,
                port,
                peer,
                case == "reverse",
                &record,
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(a.findings.len(), usize::from(variant == "ok"), "{variant}");
        if let Some(hit) = a.findings.first() {
            assert!(matches!(
                (&hit.rule, burst),
                (Rule::TlsRecordPolling { mean: 60.0, .. }, false)
                    | (Rule::TlsRecordBursts { bytes: 21 }, true)
            ));
            assert_eq!(hit.evidence().len(), 12);
            assert!(
                hit.evidence()
                    .windows(2)
                    .all(|w| w[0].packet.time <= w[1].packet.time)
            );
            let mut html = Vec::new();
            report::write_html(&mut html, &a, false).unwrap();
            let html = String::from_utf8(html).unwrap();
            assert!(html.contains("TLS application record · 21 B") && html.contains(&hit.filter()));
            assert!(!html.contains("SECRET_TLS_BYTES"));
        }
    }
}

#[test]
fn multipart_anomaly_requires_direct_ip_reply_and_matching_delimiters() {
    for (separator, host, end, reply, expected) in [
        (",", "198.51.100.20", "AB", true, true),
        (";", "198.51.100.20", "AB", true, false),
        (",", "198.51.100.21", "AB", true, false),
        (",", "198.51.100.20", "AC", true, false),
        (",", "198.51.100.20", "AB", false, false),
    ] {
        let mut input = header();
        let body = format!(
            "--AB\r\nContent-Disposition: form-data; name=\"private\"\r\n\r\nsecret\r\n--{end}--"
        );
        let post = format!(
            "POST /form HTTP/1.1\r\nHost: {host}\r\nContent-Type: multipart/form-data{separator} boundary=AB\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        http_packet(&mut input, 1, 1, post.as_bytes());
        if reply {
            http_packet(&mut input, 2, 1, b"HTTP/1.1 302 Found\r\n\r\n");
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::MalformedForm)),
            expected
        );
        let mut report = Vec::new();
        report::write_summary(&mut report, &a).unwrap();
        let summary = String::from_utf8(report).unwrap();
        assert!(!summary.contains("private") && !summary.contains("secret"));
    }
}

#[test]
fn paired_uploads_need_two_different_sizes_and_the_same_destinations() {
    for (last, size, delay, expected) in [
        (1, 90000, 10, true),
        (3, 90000, 10, false),
        (1, 70000, 10, false),
        (1, 90000, 11, false),
    ] {
        let mut input = header();
        for (i, (t, ip, n)) in [
            (0, 1, 70000),
            (1, 2, 70000),
            (100, 2, size),
            (100 + delay, last, size),
        ]
        .into_iter()
        .enumerate()
        {
            let post =
                format!("POST /upload HTTP/1.1\r\nHost: {ip}.test\r\nContent-Length: {n}\r\n\r\n");
            tcp_data(
                &mut input,
                t,
                1,
                40000 + i as u16,
                ([203, 0, 113, ip], 80),
                false,
                post.as_bytes(),
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings.iter().any(|h| matches!(
                h.rule,
                Rule::PairedUploads {
                    prior: 70000,
                    size: 90000
                }
            ) && h.evidence().len() == 4),
            expected
        );
    }
}

#[test]
fn rejected_post_cadence_needs_two_prior_failures_and_a_new_stable_size() {
    for (last, size, code, expected) in [
        (130, 200, 404, true),
        (150, 200, 404, false),
        (130, 201, 404, false),
        (130, 200, 200, false),
    ] {
        let mut input = header();
        for (i, t) in [0, 4, 10, 70, last].into_iter().enumerate() {
            let n = [240, 240, 200, 200, size][i];
            let status = if i == 4 { code } else { 404 };
            let post =
                format!("POST /sync HTTP/1.1\r\nHost: api.test\r\nContent-Length: {n}\r\n\r\n");
            let response = format!("HTTP/1.1 {status} Reply\r\n\r\n");
            let port = 40000 + i as u16;
            tcp_data(&mut input, t, 1, port, (SERVER, 80), false, post.as_bytes());
            tcp_data(
                &mut input,
                t + 1,
                1,
                port,
                (SERVER, 80),
                true,
                response.as_bytes(),
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings.iter().any(|h| matches!(
                h.rule,
                Rule::RetryPolling {
                    status: 404,
                    mean: 60.0,
                    ..
                }
            ) && h.evidence().len() == 10),
            expected
        );
    }
}

#[test]
fn image_mismatch_requires_pe_and_script_chain_requires_same_host() {
    for (host, ext, valid, link) in [
        ("files.test", "PS1", true, true),
        ("other.test", "hta", true, false),
        ("files.test", "js", true, false),
        ("files.test", "ps1", false, false),
    ] {
        let mut input = header();
        let get = format!("GET /run.{ext} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        http_packet(&mut input, 1, 1, get.as_bytes());
        http_packet(
            &mut input,
            2,
            1,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nsample",
        );
        http_packet(
            &mut input,
            3,
            100,
            b"GET /photo.jpg HTTP/1.1\r\nHost: files.test\r\n\r\n",
        );
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: IMAGE/JPEG\r\n\r\n".to_vec();
        let pe = pe_response();
        response.extend(&pe[pe.len() - 68..]);
        if !valid {
            response.pop();
        }
        http_packet(&mut input, 4, 100, &response);
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::ScriptThenPe)),
            link
        );
        assert_eq!(
            a.findings.iter().any(|h| matches!(
                h.rule,
                Rule::Download {
                    kind: FileKind::ImageMismatch,
                    ..
                }
            ) && h.priority()),
            valid
        );
        assert_eq!(a.findings.len(), usize::from(valid) + usize::from(link));
    }
}

#[test]
fn executable_zip_requires_a_complete_name_and_a_separate_direct_post() {
    for (name, host, time, download, chain) in [
        ("private.EXE", "203.0.113.8", 122, true, true),
        ("private.exe.txt", "203.0.113.8", 10, false, false),
        ("private.exe", "wrong.test", 10, true, false),
        ("private.exe", "203.0.113.8", 123, true, false),
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            1,
            1,
            b"GET /a.zip HTTP/1.1\r\nHost: files.test\r\n\r\n",
        );
        let mut zip = b"PK\x03\x04".to_vec();
        zip.resize(30, 0);
        zip[26] = name.len() as u8;
        zip.extend(name.as_bytes());
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\n\r\n".to_vec();
        response.extend(zip);
        http_packet(&mut input, 2, 1, &response);
        let peer = ([203, 0, 113, 8], 80);
        let post = format!("POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 3\r\n\r\nxyz");
        tcp_data(&mut input, time - 1, 1, 40001, peer, false, post.as_bytes());
        tcp_data(
            &mut input,
            time,
            1,
            40001,
            peer,
            true,
            b"HTTP/1.1 200 OK\r\n\r\n",
        );
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings.iter().any(|h| matches!(
                h.rule,
                Rule::Download {
                    kind: FileKind::ZippedProgram,
                    ..
                }
            )),
            download
        );
        assert_eq!(
            a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::ZipThenPost)
                    && h.filter() == "frame.number in {1, 2, 3, 4}"),
            chain
        );
        assert!(
            !a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::PeThenPost))
        );
        assert!(!a.activity[1].message.detail().contains("private"));
    }
}

#[test]
fn http_redirect_polling_needs_matching_tls_targets_on_new_connections() {
    for change in [
        "domain",
        "ip",
        "late",
        "name",
        "port",
        "reuse",
        "irregular",
        "wrong host",
        "missing",
    ] {
        let mut input = header();
        let ip = change == "ip";
        let target = if ip {
            "198.51.100.20"
        } else {
            "Files.Test:8443"
        };
        for i in 0..3u16 {
            let last = i == 2;
            let t = if last && change == "irregular" {
                280
            } else {
                u32::from(i) * 120
            };
            let host = if last && change == "wrong host" {
                "192.0.2.44"
            } else {
                "198.51.100.20"
            };
            let request =
                format!("POST /sync HTTP/1.1\r\nHost: {host}\r\nContent-Length: 1\r\n\r\nx");
            let response = format!(
                "HTTP/1.1 301 Moved\r\nLocation: https://{target}/PRIVATE?token=PRIVATE\r\n\r\n"
            );
            let port = 41000 + i;
            tcp_data(
                &mut input,
                t,
                1,
                port,
                (SERVER, 80),
                false,
                request.as_bytes(),
            );
            tcp_data(
                &mut input,
                t + 1,
                1,
                port,
                (SERVER, 80),
                true,
                response.as_bytes(),
            );
            if last && change == "missing" {
                continue;
            }
            let name = if ip {
                ""
            } else if last && change == "name" {
                "other.test"
            } else {
                "files.test"
            };
            let peer = if ip {
                (SERVER, 443)
            } else {
                (
                    [203, 0, 113, 7],
                    if last && change == "port" { 443 } else { 8443 },
                )
            };
            let tls_port = if change == "reuse" { 42000 } else { 42000 + i };
            tcp_data(
                &mut input,
                t + 3 + u32::from(last && change == "late"),
                u32::from(i) + 1,
                tls_port,
                peer,
                false,
                &hello(name),
            );
        }
        let data = analyze(&input[..]).unwrap();
        let hit = data
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::RedirectPolling { mean: 120.0, .. }));
        assert_eq!(hit.is_some(), matches!(change, "ip" | "domain"), "{change}");
        if let Some(h) = hit {
            assert_eq!(h.filter(), "frame.number in {1, 2, 3, 4, 5, 6, 7, 8, 9}");
            assert!(h.priority());
        }
        let mut html = Vec::new();
        report::write_html(&mut html, &data, false).unwrap();
        assert!(!String::from_utf8(html).unwrap().contains("PRIVATE"));
    }
}

#[test]
fn file_redirects_require_a_different_host_and_matching_client_hello() {
    for (location, delay, expected) in [
        ("https://cdn.test/PRIVATE.RAR?token=PRIVATE", 10, true),
        ("https://cdn.test/setup.exe", 11, false),
        ("https://cdn.test/image.jpg?file=PRIVATE.exe", 1, false),
        ("https://origin.test/setup.exe", 1, false),
        ("https://other.test/setup.exe", 1, false),
        ("https://cdn.test:443/PRIVATE.zip#PRIVATE", 1, true),
        ("https://PRIVATE@cdn.test/setup.exe", 1, false),
        ("https://cdn.test:65536/setup.exe", 1, false),
        (
            "https://cdn.test/PRIVATE.exe\r\nLocation: https://cdn.test/two.exe",
            1,
            false,
        ),
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            0,
            1,
            b"GET /download HTTP/1.1\r\nHost: origin.test:80\r\n\r\n",
        );
        let response =
            format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n");
        http_packet(&mut input, 1, 1, response.as_bytes());
        let name = if location.contains("origin.test") {
            "origin.test"
        } else {
            "cdn.test"
        };
        tcp_data(
            &mut input,
            1 + delay,
            1,
            41000,
            ([203, 0, 113, 8], 443),
            false,
            &hello(name),
        );
        let data = analyze(&input[..]).unwrap();
        assert_eq!(data.findings.len(), usize::from(expected), "{location}");
        if expected {
            assert!(matches!(data.findings[0].rule, Rule::FileRedirect { .. }));
            assert_eq!(data.findings[0].filter(), "frame.number in {1, 2, 3}");
        }
        let mut out = Vec::new();
        report::write_summary(&mut out, &data).unwrap();
        assert!(!String::from_utf8(out).unwrap().contains("PRIVATE"));
    }
}

#[test]
fn binary_html_distinguishes_polling_from_isolated_or_compressed_replies() {
    for (times, change, expected) in [
        (&[0, 60, 120, 180][..], "", "singles"),
        (&[0, 1, 100, 101, 205, 206, 300, 301], "chunked", "pairs"),
        (&[0, 1, 100, 101, 205, 206, 300, 305], "", "mismatch"),
        (&[0, 1, 100, 101, 205, 206, 510, 511], "", "mismatch"),
        (&[0, 20, 40], "", "mismatch"),
        (&[0, 20], "", "none"),
        (&[0, 20, 40], "retry", "none"),
        (&[0, 20, 40], "short", "none"),
        (&[0, 20, 40], "gzip", "none"),
        (&[0, 20, 40], "unicode", "none"),
        (&[0, 20, 40], "error", "none"),
    ] {
        let mut input = header();
        for (i, &t) in times.iter().enumerate() {
            let port = if change == "retry" {
                40000
            } else {
                40000 + i as u16
            };
            let request = format!(
                "POST /sync HTTP/1.1\r\nHost: api.test\r\nContent-Length: {}\r\n\r\n",
                10 + i
            );
            tcp_data(
                &mut input,
                t,
                1,
                port,
                (SERVER, 80),
                false,
                request.as_bytes(),
            );
            let status = if change == "error" { 500 } else { 200 };
            let header = match change {
                "chunked" => "Transfer-Encoding: chunked\r\n\r\n80\r\n",
                "gzip" => "Content-Encoding: gzip\r\nContent-Length: 128\r\n\r\n",
                "short" => "Content-Length: 127\r\n\r\n",
                _ => "Content-Length: 128\r\n\r\n",
            };
            let mut reply = format!(
                "HTTP/1.1 {status} Reply\r\nContent-Type: text/html; charset=UTF-8\r\n{header}"
            )
            .into_bytes();
            if change == "unicode" {
                reply.extend("é".repeat(64).as_bytes());
            } else {
                reply.extend([0xff; 72]);
                reply.extend([0; 49]);
                reply.extend(b"PRIVATE");
            }
            if change == "chunked" {
                reply.extend(b"\r\n0\r\n\r\n");
            }
            tcp_data(&mut input, t, 1, port, (SERVER, 80), true, &reply);
        }
        let data = analyze(&input[..]).unwrap();
        let found: Vec<_> = data
            .findings
            .iter()
            .filter_map(|h| match h.rule {
                Rule::BinaryHtmlPolling { paired: true, .. } => {
                    assert_eq!(h.evidence().len(), 16);
                    Some("pairs")
                }
                Rule::BinaryHtmlPolling { paired: false, .. } => Some("singles"),
                Rule::BinaryHtml => Some("mismatch"),
                _ => None,
            })
            .collect();
        assert_eq!(
            found.first().copied().unwrap_or("none"),
            expected,
            "{change}"
        );
        assert!(found.len() <= 1);
        let mut out = Vec::new();
        report::write_html(&mut out, &data, false).unwrap();
        assert!(!String::from_utf8(out).unwrap().contains("PRIVATE"));
    }
}

#[test]
fn four_regular_posts_after_ip_lookup_upgrade_the_existing_lead() {
    for (delay, reuse, last_size, expected) in [
        (10, false, 4, true),
        (11, false, 4, false),
        (10, true, 4, false),
        (10, false, 5, false),
    ] {
        let mut input = header();
        http_packet(&mut input, 0, 1, b"GET / HTTP/1.1\r\nHost: ip.test\r\n\r\n");
        http_packet(
            &mut input,
            1,
            1,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\n203.0.113.7",
        );
        for i in 0..4u16 {
            let port = if reuse { 40001 } else { 40001 + i };
            let size = if i == 3 { last_size } else { 4 };
            let request =
                format!("POST /sync HTTP/1.1\r\nHost: api.test\r\nContent-Length: {size}\r\n\r\n");
            tcp_data(
                &mut input,
                1 + delay + u32::from(i) * 120,
                u32::from(i) + 1,
                port,
                ([203, 0, 113, 9], 80),
                false,
                request.as_bytes(),
            );
        }
        let data = analyze(&input[..]).unwrap();
        assert_eq!(data.findings.len(), usize::from(delay <= 10));
        assert_eq!(
            data.findings.iter().any(
                |h| matches!(h.rule, Rule::LookupPolling { mean: 120.0, .. })
                    && h.filter() == "frame.number in {1, 2, 3, 4, 5, 6}"
            ),
            expected
        );
    }
}

#[test]
fn findings_sharing_a_download_sort_by_the_next_evidence_frame() {
    let mut input = header();
    http_packet(
        &mut input,
        0,
        1,
        b"GET /file HTTP/1.1\r\nHost: files.test\r\n\r\n",
    );
    http_packet(&mut input, 1, 1, &pe_response());
    for i in 0..4u16 {
        for peer in [9, 8] {
            tcp_data(
                &mut input,
                10 + 120 * u32::from(i),
                1,
                41000 + i,
                ([203, 0, 113, peer], 443),
                false,
                &hello(""),
            );
        }
    }
    let data = analyze(&input[..]).unwrap();
    let frames: Vec<_> = data
        .findings
        .iter()
        .filter(|h| matches!(h.rule, Rule::PeThenTls { .. }))
        .map(|h| h.evidence()[2].packet.frame)
        .collect();
    assert_eq!(frames, [3, 4]);
}

#[test]
fn tls_heartbeat_finds_interleaved_records_but_needs_an_unnamed_session_and_peer() {
    for case in [
        "valid",
        "named",
        "no peer",
        "retry",
        "late",
        "partial",
        "other socket",
        "new hello",
    ] {
        let mut input = header();
        let peer = (SERVER, 6890);
        let name = if case == "named" { "sync.test" } else { "" };
        let record = b"\x17\x03\x03\x00\x08PRIVATE!";
        tcp_data(&mut input, 0, 1, 40000, peer, false, &hello(name));
        if case != "no peer" {
            tcp_data(&mut input, 1, 1, 40000, peer, true, record);
        }
        for i in 0..8 {
            let last = i == 7;
            let t = 10 + 30 * i + u32::from(last && case == "late");
            let port = if last && case == "other socket" {
                40001
            } else {
                40000
            };
            let seq = if last && case == "retry" {
                100
            } else {
                100 + i * 50
            };
            let bytes = if last && case == "partial" {
                &record[..12]
            } else {
                record
            };
            tcp_data(&mut input, t, seq, port, peer, false, bytes);
            if i == 3 {
                tcp_data(&mut input, t + 1, 800, 40000, peer, false, record);
                if case == "new hello" {
                    tcp_data(
                        &mut input,
                        t + 2,
                        900,
                        40000,
                        peer,
                        false,
                        &hello("new.test"),
                    );
                }
            }
        }
        let a = analyze(&input[..]).unwrap();
        let hit = a
            .findings
            .iter()
            .find(|f| matches!(f.rule, Rule::TlsHeartbeat { .. }));
        assert_eq!(hit.is_some(), case == "valid", "{case}");
        if let Some(hit) = hit {
            assert_eq!(
                hit.filter(),
                "frame.number in {1, 2, 3, 4, 5, 6, 8, 9, 10, 11}"
            );
            assert!(hit.measurement().contains("30.000 s"));
            let mut html = Vec::new();
            report::write_html(&mut html, &a, false).unwrap();
            let html = String::from_utf8(html).unwrap();
            assert!(html.contains("TLS application record") && !html.contains("PRIVATE"));
        }
    }
}

#[test]
fn variable_post_polling_distinguishes_success_from_server_errors() {
    for case in [
        "ok", "error", "host", "size", "delay", "timing", "port", "fixed", "mixed",
    ] {
        let mut input = header();
        for i in 0..4u16 {
            let last = i == 3;
            let t = 60 * u32::from(i) + 10 * u32::from(last && case == "timing");
            let ip = if case == "host" {
                "198.51.100.21"
            } else {
                "198.51.100.20"
            };
            let n = if case == "fixed" { 400 } else { 400 + i };
            let port = if case == "port" { 40000 } else { 40000 + i };
            let status = if case == "error" || (case == "mixed" && last) {
                503
            } else {
                200
            };
            let req = format!("POST /sync HTTP/1.1\r\nHost: {ip}\r\nContent-Length: {n}\r\n\r\n");
            let body = if last && case == "size" {
                "longer"
            } else {
                "ok"
            };
            let res = format!("HTTP/1.1 {status} Reply\r\n\r\n{body}");
            let delay = if last && case == "delay" { 3 } else { 1 };
            tcp_data(
                &mut input,
                t,
                u32::from(i) * 100,
                port,
                (SERVER, 80),
                false,
                req.as_bytes(),
            );
            tcp_data(
                &mut input,
                t + delay,
                u32::from(i) * 100,
                port,
                (SERVER, 80),
                true,
                res.as_bytes(),
            );
        }
        let a = analyze(&input[..]).unwrap();
        let hit = a
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::DirectPolling { .. }));
        assert_eq!(hit.is_some(), matches!(case, "ok" | "error"), "{case}");
        if let Some(hit) = hit {
            assert_eq!(hit.title().starts_with("Possible C2"), case == "ok");
            assert_eq!(hit.filter(), "frame.number in {1, 2, 3, 4, 5, 6, 7, 8}");
        }
    }
}

#[test]
fn upload_burst_needs_distinct_sites_ips_and_consistent_type() {
    for case in ["ok", "hostname", "ip", "late", "mime", "form", "mixed"] {
        let mut input = header();
        for i in 0..16u8 {
            let name = if case == "hostname" { 0 } else { i };
            let address = if case == "ip" { 1 } else { i + 1 };
            let t = if case == "late" && i == 15 { 11 } else { 0 };
            let mime = if case == "mime" {
                "text/plain"
            } else if case == "form" || (case == "mixed" && i == 15) {
                "application/x-www-form-urlencoded"
            } else {
                "application/octet-stream"
            };
            let req = format!(
                "POST /sync HTTP/1.1\r\nHost: site{name}.test\r\nContent-Type: {mime}\r\nContent-Length: 100\r\n\r\n"
            );
            tcp_data(
                &mut input,
                t,
                1,
                40000 + u16::from(i),
                ([198, 51, 100, address], 80),
                false,
                req.as_bytes(),
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::BinaryFanout)),
            case == "ok",
            "{case}"
        );
        assert_eq!(
            a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::FormFanout)),
            case == "form",
            "{case}"
        );
    }
}

#[test]
fn binary_gets_require_repeated_mismatches_in_uncompressed_html() {
    for case in ["ok", "compressed", "short", "late", "text", "host", "retry"] {
        let mut input = header();
        for i in 0..4 {
            let t = if i == 3 && case == "late" { 31 } else { i * 2 };
            let name = if i == 3 && case == "host" {
                "b.test"
            } else {
                "a.test"
            };
            let req = format!("GET /sync?private HTTP/1.1\r\nHost: {name}\r\n\r\n");
            let seq = if case == "retry" { 1 } else { i * 200 };
            http_packet(&mut input, t, seq, req.as_bytes());
            let enc = if case == "compressed" {
                "Content-Encoding: gzip\r\n"
            } else {
                ""
            };
            let mut res =
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{enc}\r\n").into_bytes();
            res.extend([if case == "text" { b' ' } else { 1 }; 128]);
            if case == "short" {
                res.pop();
            }
            http_packet(&mut input, t + 1, seq, &res);
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::BinaryGets)),
            case == "ok",
            "{case}"
        );
    }
}

#[test]
fn split_download_links_only_the_next_contiguous_unencoded_body() {
    for case in [
        "pe",
        "zip",
        "gap",
        "port",
        "late",
        "short",
        "gzip",
        "duplicate length",
        "head",
        "status",
        "retry",
    ] {
        let mut input = header();
        let method = if case == "head" { "HEAD" } else { "GET" };
        http_packet(
            &mut input,
            0,
            1,
            format!("{method} /data HTTP/1.1\r\nHost: files.test\r\n\r\n").as_bytes(),
        );
        let length = if case == "short" { 67 } else { 68 };
        let extra = match case {
            "gzip" => "Content-Encoding: gzip\r\n",
            "duplicate length" => "Content-Length: 68\r\n",
            _ => "",
        };
        let status = if case == "status" { 404 } else { 200 };
        let headers = format!("HTTP/1.1 {status} Reply\r\nContent-Length: {length}\r\n{extra}\r\n");
        let start = u32::MAX - 5;
        http_packet(&mut input, 1, start, headers.as_bytes());
        if case == "retry" {
            http_packet(&mut input, 1, start, headers.as_bytes());
        }
        let seq = start.wrapping_add(headers.len() as u32) + u32::from(case == "gap");
        let pe = pe_response();
        let mut zip = b"PK\x03\x04".to_vec();
        zip.resize(30, 0);
        zip[26] = 10;
        zip.extend(b"secret.scr");
        let body = if case == "zip" {
            &zip[..]
        } else {
            &pe[pe.len() - 68..]
        };
        let port = if case == "port" { 40001 } else { 40000 };
        tcp_data(
            &mut input,
            if case == "late" { 4 } else { 2 },
            seq,
            port,
            (SERVER, 80),
            true,
            body,
        );
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings.len(),
            usize::from(matches!(case, "pe" | "zip" | "retry")),
            "{case}"
        );
        if let Some(hit) = a.findings.first() {
            assert_eq!(
                hit.filter(),
                if case == "retry" {
                    "frame.number in {1, 2, 4}"
                } else {
                    "frame.number in {1, 2, 3}"
                }
            );
            assert_eq!(
                hit.title(),
                if case == "zip" {
                    FileKind::ZippedProgram
                } else {
                    FileKind::WindowsPe
                }
                .title()
            );
            let detail = a.detail(hit, &hit.evidence()[2]);
            assert!(detail.contains("headers #2") && !detail.contains("secret"));
        }
    }
}

#[test]
fn chunked_gzip_reassembles_only_valid_chunk_data() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;
    let pe = pe_response();
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(&pe[pe.len() - 68..]).unwrap();
    let bytes = gzip.finish().unwrap();
    for case in [
        "ok",
        "bad separator",
        "bad size",
        "bad checksum",
        "ambiguous",
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            1,
            1,
            b"GET / HTTP/1.1\r\nHost: files.test\r\n\r\n",
        );
        let extra = if case == "ambiguous" {
            "Content-Length: 70\r\n"
        } else {
            ""
        };
        let mut response = format!("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n{extra}\r\na\r\n").into_bytes();
        response.extend(&bytes[..10]);
        response.extend(if case == "bad separator" {
            b"xx"
        } else {
            b"\r\n"
        });
        let size = if case == "bad size" {
            "no".into()
        } else {
            format!("{:x}", bytes.len() - 10)
        };
        response.extend(format!("{size};part=2\r\n").as_bytes());
        response.extend(&bytes[10..]);
        if case == "bad checksum" {
            let index = response.len() - 8;
            response[index] ^= 1;
        }
        response.extend(b"\r\n0\r\n\r\n");
        http_packet(&mut input, 2, 1, &response);
        let data = analyze(&input[..]).unwrap();
        assert_eq!(
            data.findings.iter().any(|h| matches!(
                h.rule,
                Rule::Download {
                    kind: FileKind::ImageMismatch,
                    ..
                }
            )),
            case == "ok",
            "{case}"
        );
    }
}

#[test]
fn callback_needs_all_four_ordered_exchanges_and_distinct_servers() {
    for case in [
        "ok",
        "split",
        "gap",
        "host",
        "path",
        "no lookup",
        "same server",
        "text",
        "failed",
        "late",
        "same port",
        "wrong type",
    ] {
        let mut input = header();
        let peer = ([203, 0, 113, 1], 80);
        let files = if case == "same server" {
            peer
        } else {
            ([203, 0, 113, 2], 80)
        };
        if case != "no lookup" {
            http_packet(&mut input, 0, 1, b"GET / HTTP/1.1\r\nHost: ip.test\r\n\r\n");
            http_packet(&mut input, 1, 1, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\n203.0.113.7");
        }
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nOK";
        tcp_data(
            &mut input,
            2,
            1,
            41000,
            peer,
            false,
            b"POST /a/update HTTP/1.1\r\nHost: api.test\r\nContent-Length: 3\r\n\r\none",
        );
        tcp_data(&mut input, 3, 1, 41000, peer, true, ok);
        tcp_data(
            &mut input,
            4,
            1,
            42000,
            files,
            false,
            b"GET /asset HTTP/1.1\r\nHost: files.test\r\n\r\n",
        );
        let mut res = b"HTTP/1.1 200 OK\r\nContent-Length: 512\r\n\r\n".to_vec();
        let body = [if case == "text" { b'x' } else { 1 }; 512];
        if matches!(case, "split" | "gap") {
            tcp_data(&mut input, 5, 1, 42000, files, true, &res);
            let seq = 1 + res.len() as u32 + u32::from(case == "gap");
            tcp_data(&mut input, 6, seq, 42000, files, true, &body);
        } else {
            res.extend(body);
            tcp_data(&mut input, 5, 1, 42000, files, true, &res);
        }
        let port = if case == "same port" { 41000 } else { 41001 };
        let host = if case == "host" {
            "other.test"
        } else {
            "api.test"
        };
        let path = if case == "path" { "other" } else { "update" };
        let mime = if case == "wrong type" {
            "text/plain"
        } else {
            "application/octet-stream"
        };
        let req = format!(
            "POST /b/{path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {mime}\r\nContent-Length: 7\r\n\r\nPRIVATE"
        );
        let t = if case == "late" { 122 } else { 7 };
        tcp_data(&mut input, t, 201, port, peer, false, req.as_bytes());
        let response = if case == "failed" {
            &b"HTTP/1.1 403 Forbidden\r\n\r\n"[..]
        } else {
            ok
        };
        tcp_data(&mut input, t + 1, 201, port, peer, true, response);
        let data = analyze(&input[..]).unwrap();
        let hit = data
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::DownloadCallback));
        assert_eq!(hit.is_some(), matches!(case, "ok" | "split"), "{case}");
        assert_eq!(
            data.findings.len(),
            usize::from(case != "no lookup"),
            "{case}"
        );
        if let Some(hit) = hit {
            assert_eq!(hit.evidence().len(), if case == "split" { 9 } else { 8 });
            assert!(
                hit.measurement()
                    .contains(if case == "split" { "1.00 s" } else { "2.00 s" })
            );
            let mut out = Vec::new();
            report::write_html(&mut out, &data, false).unwrap();
            let html = String::from_utf8(out).unwrap();
            assert!(html.contains(&hit.filter()) && !html.contains("PRIVATE"));
        }
    }
}

#[test]
fn key_markers_need_two_successful_direct_posts_and_stay_private() {
    for case in ["ok", "missing end", "named", "late", "failed", "same port"] {
        let mut input = header();
        let host = if case == "named" {
            "api.test"
        } else {
            "198.51.100.20"
        };
        let req = format!("POST /sync HTTP/1.1\r\nHost: {host}\r\nContent-Length: 1\r\n\r\nx");
        let mut body = "-----BEGIN PUBLIC KEY-----\nPRIVATE\n".to_owned();
        if case != "missing end" {
            body.push_str("-----END PUBLIC KEY-----\n");
        }
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        http_packet(&mut input, 0, 1, req.as_bytes());
        http_packet(&mut input, 1, 1, reply.as_bytes());
        let port = if case == "same port" { 40000 } else { 40001 };
        let t = if case == "late" { 122 } else { 20 };
        tcp_data(
            &mut input,
            t,
            401,
            port,
            (SERVER, 80),
            false,
            req.as_bytes(),
        );
        let status = if case == "failed" { 500 } else { 200 };
        tcp_data(
            &mut input,
            t + 1,
            401,
            port,
            (SERVER, 80),
            true,
            format!("HTTP/1.1 {status} Reply\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );
        let data = analyze(&input[..]).unwrap();
        assert_eq!(
            data.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::KeyReply)),
            case == "ok",
            "{case}"
        );
        let mut out = Vec::new();
        report::write_summary(&mut out, &data).unwrap();
        assert!(!String::from_utf8(out).unwrap().contains("PRIVATE"));
    }
}

#[test]
fn account_redirect_requires_nested_labels_and_matching_tls_peer() {
    for (target, peer, expected) in [
        ("www.locked.confirm.account.origin.test", SERVER, true),
        ("www.billingupdate.authlogin.cdn.origin.test", SERVER, true),
        ("www.locked.confirm.account.origin.test", CLIENT, false),
        ("www.locked.confirm.origin.test", SERVER, false),
        ("www.static.assets.account.origin.test", SERVER, false),
        ("www.locked.confirm.account.otherorigin.test", SERVER, false),
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            0,
            1,
            b"GET / HTTP/1.1\r\nHost: origin.test\r\n\r\n",
        );
        http_packet(
            &mut input,
            1,
            1,
            format!("HTTP/1.1 302 Found\r\nLocation: https://{target}/\r\n\r\n").as_bytes(),
        );
        tcp_data(&mut input, 2, 1, 41000, (peer, 443), false, &hello(target));
        let data = analyze(&input[..]).unwrap();
        assert_eq!(
            data.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::AccountRedirect)),
            expected,
            "{target}"
        );
    }
}

#[test]
fn growing_replies_need_three_successful_form_posts_and_binary_evidence() {
    for case in [
        "ok",
        "failed",
        "no reply",
        "wrong host",
        "type",
        "text",
        "flat",
        "late",
        "retry",
        "overlap",
    ] {
        let mut input = header();
        for (i, mut n) in [350, 1024, 8192].into_iter().enumerate() {
            let t = if i == 2 && case == "late" {
                60
            } else {
                i as u32 * 2
            };
            let seq = if case == "retry" {
                1
            } else {
                1 + 2048 * i as u32
            };
            let host = if case == "wrong host" {
                "198.51.100.21"
            } else {
                "198.51.100.20"
            };
            let mime = if i == 1 && case == "type" {
                "text/plain"
            } else {
                "application/x-www-form-urlencoded"
            };
            let req = format!(
                "POST /update?SECRET HTTP/1.1\r\nHost: {host}\r\nContent-Type: {mime}\r\nContent-Length: 6\r\n\r\nSECRET"
            );
            http_packet(&mut input, t, seq, req.as_bytes());
            if case == "no reply" && i == 2 {
                continue;
            }
            if case == "flat" {
                n = 1024;
            }
            let status = if case == "failed" && i == 1 { 404 } else { 200 };
            let mut res = format!("HTTP/1.1 {status} Reply\r\nContent-Type: application/octet-stream\r\nContent-Length: {n}\r\n\r\n").into_bytes();
            res.extend(vec![if case == "text" { b'x' } else { 1 }; n.min(512)]);
            let delay = if case == "overlap" && i == 0 { 3 } else { 1 };
            http_packet(&mut input, t + delay, seq, &res);
        }
        let a = analyze(&input[..]).unwrap();
        let hit = a
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::StagedReplies { .. }));
        assert_eq!(hit.is_some(), case == "ok", "{case}");
        if let Some(h) = hit {
            assert!(h.priority());
            assert_eq!(h.filter(), "frame.number in {1, 2, 3, 4, 5, 6}");
            assert!(h.measurement().contains("350 → 1024 → 8192"));
            let mut out = Vec::new();
            report::write_html(&mut out, &a, false).unwrap();
            let html = String::from_utf8(out).unwrap();
            assert!(html.contains(h.title()) && !html.contains("SECRET"));
        }
    }
}

#[test]
fn binary_callback_requires_an_ordered_cross_site_transfer_and_return() {
    for case in [
        "ok",
        "split",
        "same peer",
        "other site",
        "late",
        "failed",
        "small",
        "text",
        "no binary",
        "nonempty",
    ] {
        let mut input = header();
        let post = b"POST /sync HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/octet-stream\r\nContent-Length: 6\r\n\r\nSECRET";
        http_packet(&mut input, 0, 1, post);
        let mut reply =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 128\r\n\r\n".to_vec();
        reply.extend([if case == "no binary" { b'a' } else { 1 }; 128]);
        http_packet(&mut input, 1, 1, &reply);
        let peer = if case == "same peer" {
            (SERVER, 80)
        } else {
            ([203, 0, 113, 1], 80)
        };
        let request = format!(
            "POST /asset HTTP/1.1\r\nHost: cdn.test\r\nContent-Length: {}\r\n\r\n",
            u8::from(case == "nonempty")
        );
        tcp_data(&mut input, 2, 1, 40001, peer, false, request.as_bytes());
        let size = if case == "small" { 512 } else { 262144 };
        let mut file = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {size}\r\n\r\n"
        )
        .into_bytes();
        let body = [if case == "text" { b'a' } else { 1 }; 512];
        if case == "split" {
            tcp_data(&mut input, 3, 1, 40001, peer, true, &file);
            tcp_data(
                &mut input,
                4,
                1 + file.len() as u32,
                40001,
                peer,
                true,
                &body,
            );
        } else {
            file.extend(body);
            tcp_data(&mut input, 3, 1, 40001, peer, true, &file);
        }
        let last = ([203, 0, 113, 2], 80);
        let t = if case == "late" { 120 } else { 5 };
        let mut req = post.to_vec();
        if case == "other site" {
            req = String::from_utf8(req)
                .unwrap()
                .replace("app.test", "other.test")
                .into_bytes();
        }
        tcp_data(&mut input, t, 1, 40002, last, false, &req);
        let status = if case == "failed" { 403 } else { 200 };
        tcp_data(
            &mut input,
            t + 1,
            1,
            40002,
            last,
            true,
            format!("HTTP/1.1 {status} Reply\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );
        let a = analyze(&input[..]).unwrap();
        let hit = a
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::BinaryCallback));
        assert_eq!(hit.is_some(), matches!(case, "ok" | "split"), "{case}");
        if let Some(h) = hit {
            assert!(h.priority());
            assert_eq!(h.evidence().len(), if case == "split" { 7 } else { 6 });
            assert!(h.route().contains("203.0.113.2"));
        }
    }
}

#[test]
fn page_redirect_requires_small_complete_html_and_matching_contact() {
    for case in [
        "refresh",
        "script",
        "unrelated",
        "late",
        "comment",
        "slow",
        "truncated",
        "same",
        "userinfo",
        "wrong scheme",
    ] {
        let mut input = header();
        http_packet(
            &mut input,
            0,
            1,
            b"GET / HTTP/1.1\r\nHost: origin.test\r\n\r\n",
        );
        let host = match case {
            "same" => "origin.test",
            "userinfo" => "SECRET@target.test",
            _ => "target.test",
        };
        let delay = if case == "slow" { 10 } else { 1 };
        let mut body =
            format!(r#"<meta http-equiv="Refresh" content="{delay};URL=http://{host}/SECRET">"#);
        if case == "script" {
            body = r#"<script>var url="https://target.test/SECRET";top.location=url;</script>"#
                .to_owned();
        }
        if case == "comment" {
            body = format!("<!--{body}-->");
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
            body.len() + usize::from(case == "truncated")
        );
        http_packet(&mut input, 1, 1, response.as_bytes());
        if matches!(case, "script" | "wrong scheme") {
            tcp_data(
                &mut input,
                2,
                1,
                41000,
                (SERVER, 443),
                false,
                &hello("target.test"),
            );
        } else {
            let dest = match case {
                "same" => "origin.test",
                "unrelated" => "other.test",
                _ => "target.test",
            };
            let next = format!("GET / HTTP/1.1\r\nHost: {dest}\r\n\r\n");
            http_packet(
                &mut input,
                if case == "late" { 12 } else { 2 },
                500,
                next.as_bytes(),
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings.len(),
            usize::from(matches!(case, "refresh" | "script")),
            "{case}"
        );
        if let Some(h) = a.findings.first() {
            assert!(matches!(h.rule, Rule::PageRedirect) && !h.priority());
            assert_eq!(h.filter(), "frame.number in {1, 2, 3}");
        }
        let mut out = Vec::new();
        report::write_summary(&mut out, &a).unwrap();
        assert!(!String::from_utf8(out).unwrap().contains("SECRET"));
    }
}

#[test]
fn missing_zip_header_excludes_partial_encoded_or_recognizable_responses() {
    for case in ["ok", "range", "zip", "gzip", "partial", "text", "other"] {
        let mut input = header();
        let ext = if case == "other" { "bin" } else { "zip" };
        http_packet(
            &mut input,
            0,
            1,
            format!("GET /file.{ext} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes(),
        );
        let status = if case == "partial" { 206 } else { 200 };
        let extra = match case {
            "range" => "Content-Range: bytes 500-1011/1012\r\n",
            "gzip" => "Content-Encoding: gzip\r\n",
            _ => "",
        };
        let mut reply = format!("HTTP/1.1 {status} Reply\r\nContent-Type: application/zip\r\n{extra}Content-Length: 512\r\n\r\n").into_bytes();
        let mut body = [if case == "text" { b'a' } else { 1 }; 512];
        if case == "zip" {
            body[..4].copy_from_slice(b"PK\x03\x04");
        }
        reply.extend(body);
        http_packet(&mut input, 1, 1, &reply);
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings.iter().any(|h| matches!(
                h.rule,
                Rule::Download {
                    kind: FileKind::MissingZipHeader,
                    ..
                }
            )),
            case == "ok",
            "{case}"
        );
    }
}

fn downloaded_pe() -> Vec<u8> {
    let mut input = header();
    http_packet(
        &mut input,
        0,
        1,
        b"GET /file HTTP/1.1\r\nHost: files.test\r\n\r\n",
    );
    http_packet(&mut input, 1, 1, &pe_response());
    input
}

#[test]
fn irc_after_download_follows_the_socket_on_any_port() {
    for port in [443, 6667, 29571] {
        for complete in [false, true] {
            let mut input = downloaded_pe();
            let peer = ([203, 0, 113, 77], port);
            tcp_data(
                &mut input,
                3,
                1,
                45000,
                peer,
                false,
                b"USER test 0 * :Private\r\n",
            );
            let reply_port = if complete { 45000 } else { 45001 };
            tcp_data(
                &mut input,
                4,
                1,
                reply_port,
                peer,
                true,
                b":server 001 test :welcome\r\n",
            );
            tcp_data(&mut input, 5, 100, 45000, peer, false, b"JOIN #Private\r\n");
            let data = analyze(&input[..]).unwrap();
            let hit = data
                .findings
                .iter()
                .find(|f| matches!(f.rule, Rule::PeThenIrc));
            assert_eq!(hit.is_some(), complete);
            if let Some(hit) = hit {
                assert!(hit.measurement().contains(&format!("TCP/{port},")));
                assert_eq!(hit.filter(), "frame.number in {1, 2, 3, 4, 5}");
            }
        }
    }
}

#[test]
fn hex_checkins_require_independent_exchanges_and_hide_values() {
    for case in [
        "query",
        "form",
        "rotate",
        "wrong host",
        "same length",
        "padding",
        "other site",
        "late",
        "short span",
        "same port",
        "incomplete",
        "error",
        "long reply",
        "user agent",
    ] {
        let mut input = header();
        for (i, mut t) in [0, 11, 28, 64, 165].into_iter().enumerate() {
            let last = i == 4;
            if case == "short span" {
                t = i as u32 * 3;
            }
            let peer = if matches!(case, "rotate" | "wrong host") {
                ([203, 0, 113, 70 + i as u8], 3157)
            } else {
                (SERVER, 8080)
            };
            let host = match case {
                "wrong host" if last => "192.0.2.50".to_string(),
                "rotate" | "wrong host" => std::net::Ipv4Addr::from(peer.0).to_string(),
                "other site" if last => "other.test".to_string(),
                _ => "service.test".to_string(),
            };
            let port = if case == "same port" {
                42000
            } else {
                42000 + i as u16
            };
            let token = "abcdef0123456789";
            let request = if matches!(case, "form" | "user agent") {
                let body = format!("{}={}", token.repeat(i + 1), "PRIVATE".repeat(8));
                let agent = if case == "user agent" {
                    "User-Agent: browser\r\n"
                } else {
                    ""
                };
                format!(
                    "POST /log HTTP/1.1\r\nHost: {host}\r\n{agent}Content-Type: application/x-www-form-urlencoded; charset=UTF-8\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            } else {
                let value = if case == "padding" {
                    "0".repeat(128 + i * 2)
                } else {
                    token.repeat(if case == "same length" { 8 } else { 8 + i })
                };
                let prefix = if case == "rotate" { "" } else { "p=" };
                format!("GET /log?{prefix}{value} HTTP/1.1\r\nHost: {host}\r\n\r\n")
            };
            tcp_data(&mut input, t, 1, port, peer, false, request.as_bytes());
            let status = if case == "error" && last { 404 } else { 200 };
            let body = if case == "long reply" && last {
                "abcdef"
            } else {
                "abc"
            };
            let length = body.len() + usize::from(case == "incomplete" && last);
            let response = format!(
                "HTTP/1.1 {status} Reply\r\nContent-Type: text/html\r\nContent-Length: {length}\r\n\r\n{body}"
            );
            let delay = if case == "late" && last { 11 } else { 1 };
            tcp_data(
                &mut input,
                t + delay,
                1,
                port,
                peer,
                true,
                response.as_bytes(),
            );
        }
        let data = analyze(&input[..]).unwrap();
        let hit = data
            .findings
            .iter()
            .find(|f| matches!(f.rule, Rule::HexCheckins { .. }));
        assert_eq!(
            hit.is_some(),
            matches!(case, "query" | "form" | "rotate"),
            "{case}"
        );
        if let Some(hit) = hit {
            assert_eq!(
                hit.filter(),
                "frame.number in {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}"
            );
            assert_eq!(hit.route().contains("5 IPs"), case == "rotate");
            let mut output = Vec::new();
            report::write_html(&mut output, &data, false).unwrap();
            report::write_summary(&mut output, &data).unwrap();
            let text = String::from_utf8(output).unwrap();
            assert!(text.contains(hit.title()) && text.contains(&hit.measurement()));
            assert!(!text.contains("abcdef0123456789") && !text.contains("PRIVATE"));
        }
    }
}

#[test]
fn repeated_hex_checkins_show_new_servers_only_from_qualifying_windows() {
    let mut input = header();
    for (i, id) in [1, 2, 3, 4, 5, 6, 6, 7].into_iter().enumerate() {
        let peer = ([203, 0, 113, id], 9135);
        let port = 44000 + i as u16;
        let t = i as u32 * 30;
        let req = format!(
            "GET /sync?data={} HTTP/1.1\r\nHost: 203.0.113.{id}\r\n\r\n",
            "1234567890abcdef".repeat(10)
        );
        tcp_data(&mut input, t, 1, port, peer, false, req.as_bytes());
        tcp_data(
            &mut input,
            t + 1,
            1,
            port,
            peer,
            true,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok",
        );
    }
    let analysis = analyze(&input[..]).unwrap();
    let hits: Vec<_> = analysis
        .findings
        .iter()
        .filter(|f| matches!(f.rule, Rule::HexCheckins { .. }))
        .collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].filter(),
        "frame.number in {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}"
    );
    assert!(hits[0].route().contains("6 IPs"));
}

#[test]
fn callback_ports_need_three_distinct_answered_services_after_download() {
    for change in [
        "ok",
        "late",
        "repeat",
        "missing",
        "other peer",
        "same site",
        "no pe",
    ] {
        let mut input = if change == "no pe" {
            header()
        } else {
            downloaded_pe()
        };
        for i in 0..3u16 {
            let peer = match change {
                "same site" => SERVER,
                "other peer" if i == 2 => [203, 0, 113, 3],
                _ => [203, 0, 113, 1],
            };
            let port = if change == "repeat" { 9000 } else { 9000 + i };
            let time = if change == "late" && i == 2 {
                35
            } else {
                3 + 15 * u32::from(i)
            };
            let mut syn = Vec::new();
            PacketBuilder::ethernet2([1; 6], [2; 6])
                .ipv4(CLIENT, peer, 64)
                .tcp(41000 + i, port, 100, 4096)
                .syn()
                .write(&mut syn, &[])
                .unwrap();
            append(&mut input, time, 0, &syn);
            let mut reply = Vec::new();
            let ack = if change == "missing" && i == 2 {
                102
            } else {
                101
            };
            PacketBuilder::ethernet2([2; 6], [1; 6])
                .ipv4(peer, CLIENT, 64)
                .tcp(port, 41000 + i, 200, 4096)
                .syn()
                .ack(ack)
                .write(&mut reply, &[])
                .unwrap();
            append(&mut input, time, 100, &reply);
        }
        let a = analyze(&input[..]).unwrap();
        let hit = a
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::PeCallbackPorts));
        assert_eq!(hit.is_some(), change == "ok", "{change}");
        if let Some(h) = hit {
            assert_eq!(h.filter(), "frame.number in {1, 2, 3, 5, 7}");
            assert_eq!(a.detail(h, &h.evidence()[4]), "SYN-ACK #8");
        }
    }
}

#[test]
fn short_tls_callback_needs_distinct_peers_and_two_contiguous_exchanges() {
    for change in [
        "ok",
        "named",
        "no pe",
        "no lookup",
        "same peer",
        "gap",
        "late",
        "invalid",
        "retry",
    ] {
        let mut input = if change == "no pe" {
            header()
        } else {
            downloaded_pe()
        };
        let ip = ([203, 0, 113, 1], 80);
        if change != "no lookup" {
            tcp_data(
                &mut input,
                2,
                1,
                40001,
                ip,
                false,
                b"GET / HTTP/1.1\r\nHost: ip.test\r\n\r\n",
            );
            tcp_data(&mut input,3,1,40001,ip,true,b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\n192.0.2.1");
        }
        let peer = (
            if change == "same peer" {
                SERVER
            } else {
                [203, 0, 113, 2]
            },
            443,
        );
        let name = if change == "named" {
            "test.example"
        } else {
            ""
        };
        tcp_data(&mut input, 4, 1, 40002, peer, false, &hello(name));
        for i in 0..4 {
            let mut record = [23, 3, 3, 0, 3, 1, 2, 3];
            if change == "invalid" && i == 3 {
                record[4] = 4;
            }
            let seq = match change {
                "gap" if i == 2 => 109,
                "retry" if i == 2 => 100,
                _ => 100 + (i / 2) * 8,
            };
            let time = if change == "late" && i == 3 {
                10
            } else {
                5 + i
            };
            tcp_data(&mut input, time, seq, 40002, peer, i % 2 == 1, &record);
        }
        let a = analyze(&input[..]).unwrap();
        let hit = a
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::PeTlsCallback));
        assert_eq!(hit.is_some(), change == "ok", "{change}");
        if let Some(h) = hit {
            assert_eq!(h.filter(), "frame.number in {1, 2, 3, 4, 5, 6, 7, 8, 9}");
            assert!(
                a.detail(h, &h.evidence()[5])
                    .contains("TLS application record")
            );
            assert!(
                !a.findings
                    .iter()
                    .any(|f| matches!(f.rule, Rule::IpLookupThenContact { .. }))
            );
        }
    }
}

#[test]
fn binary_callbacks_need_two_large_mismatches_even_when_status_is_404() {
    for change in [
        "200", "404", "mixed", "text", "gzip", "small", "late", "retry", "proxy", "no pe",
    ] {
        let mut input = if change == "no pe" {
            header()
        } else {
            downloaded_pe()
        };
        for i in 0..2u16 {
            let host = if change == "proxy" {
                "203.0.113.2"
            } else {
                "203.0.113.1"
            };
            let mut post =
                format!("POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 128\r\n\r\n")
                    .into_bytes();
            post.extend([if change == "text" { b'A' } else { 0 }; 128]);
            let status = if change == "200" || change == "mixed" && i == 1 {
                200
            } else {
                404
            };
            let size = if change == "small" { 65535 } else { 65536 };
            let encoding = if change == "gzip" {
                "Content-Encoding: gzip\r\n"
            } else {
                ""
            };
            let mut reply=format!("HTTP/1.1 {status} Response\r\nContent-Type: text/html\r\n{encoding}Content-Length: {size}\r\n\r\n").into_bytes();
            reply.extend([0; 128]);
            let t = if change == "late" && i == 1 {
                601
            } else {
                5 + u32::from(i) * 300
            };
            let port = if change == "retry" { 40001 } else { 40001 + i };
            let peer = ([203, 0, 113, 1], 8080);
            tcp_data(&mut input, t, 1, port, peer, false, &post);
            tcp_data(&mut input, t + 1, 1, port, peer, true, &reply);
        }
        let a = analyze(&input[..]).unwrap();
        let hit = a
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::PeBinaryPosts { .. }));
        assert_eq!(hit.is_some(), matches!(change, "200" | "404"), "{change}");
        if let Some(h) = hit {
            assert!(h.measurement().contains(change));
            assert_eq!(h.filter(), "frame.number in {1, 2, 3, 4, 5, 6}");
            assert!(
                !a.findings
                    .iter()
                    .any(|f| matches!(f.rule, Rule::PeThenPost))
            );
        }
    }
}

#[test]
fn cleartext_form_requires_complete_fields_and_does_not_retain_their_values() {
    for change in [
        "inline",
        "split",
        "gap",
        "empty",
        "late",
        "encoded",
        "duplicate length",
    ] {
        let mut input = header();
        let body = if change == "empty" {
            "email=PRIVATE&phone=123&zip="
        } else {
            "email=PRIVATE&phone=123&zip=11111"
        };
        let extra = match change {
            "encoded" => "Content-Encoding: gzip\r\n",
            "duplicate length" => "Content-Length: 1\r\n",
            _ => "",
        };
        let mut post = format!(
            "POST /join HTTP/1.1\r\nHost: forms.test\r\nContent-Type: application/x-www-form-urlencoded\r\n{extra}Content-Length: {}\r\n\r\n",
            body.len()
        );
        if change == "inline" {
            post.push_str(body);
        }
        http_packet(&mut input, 0, 1, post.as_bytes());
        if change != "inline" {
            let seq = 1 + post.len() as u32 + u32::from(change == "gap");
            http_packet(
                &mut input,
                if change == "late" { 3 } else { 1 },
                seq,
                body.as_bytes(),
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings.len(),
            usize::from(matches!(change, "inline" | "split")),
            "{change}"
        );
        if let Some(h) = a.findings.first() {
            assert!(matches!(h.rule, Rule::ContactForm));
            assert_eq!(h.evidence().len(), if change == "inline" { 1 } else { 2 });
        }
        let mut out = Vec::new();
        report::write_summary(&mut out, &a).unwrap();
        report::write_html(&mut out, &a, false).unwrap();
        assert!(!String::from_utf8(out).unwrap().contains("PRIVATE"));
        assert!(!format!("{:?}", a.activity).contains("PRIVATE"));
    }
}

#[test]
fn numeric_script_needs_named_referrer_and_matching_peer_and_mime() {
    for change in ["ok", "unrelated", "numeric", "text", "failed"] {
        let mut input = header();
        let domain = if change == "numeric" {
            "198.51.100.20"
        } else {
            "page.test"
        };
        let host = if change == "unrelated" {
            "198.51.100.21"
        } else {
            "198.51.100.20"
        };
        let mime = if change == "text" {
            "text/plain"
        } else {
            "application/javascript"
        };
        let code = if change == "failed" { 404 } else { 200 };
        for seq in [1, 1000] {
            http_packet(&mut input,seq,seq,format!("GET /a.js HTTP/1.1\r\nHost: {host}\r\nReferer: https://{domain}/PRIVATE\r\n\r\n").as_bytes());
            http_packet(
                &mut input,
                seq + 1,
                seq,
                format!(
                    "HTTP/1.1 {code} Reply\r\nContent-Length: 1\r\nContent-Type: {mime}\r\n\r\nx"
                )
                .as_bytes(),
            );
        }
        let a = analyze(&input[..]).unwrap();
        assert_eq!(a.findings.len(), usize::from(change == "ok"), "{change}");
        assert!(!format!("{:?}", a.activity).contains("PRIVATE"));
    }
}

#[test]
fn numeric_pdf_redirect_needs_matching_tls_target() {
    for (file, name, expected) in [
        ("1234567890123456.pdf", "other.test", true),
        ("1234567890123456.pdf", "wrong.test", false),
        ("123456789012345.pdf", "other.test", false),
        ("1234567890123456.png", "other.test", false),
        ("1234567890123456.pdf", "origin.test", false),
    ] {
        let mut input = header();
        let target = if name == "origin.test" {
            name
        } else {
            "other.test"
        };
        http_packet(
            &mut input,
            1,
            1,
            format!("GET /{file} HTTP/1.1\r\nHost: origin.test\r\n\r\n").as_bytes(),
        );
        http_packet(
            &mut input,
            2,
            1,
            format!("HTTP/1.1 302 Found\r\nLocation: https://{target}/PRIVATE\r\n\r\n").as_bytes(),
        );
        tcp_data(
            &mut input,
            3,
            1,
            41000,
            ([203, 0, 113, 1], 443),
            false,
            &hello(name),
        );
        let a = analyze(&input[..]).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|h| matches!(h.rule, Rule::DocumentRedirect)),
            expected,
            "{file} {name}"
        );
    }
}

#[test]
fn short_tls_polling_requires_two_way_records_and_distinct_sockets() {
    for case in [
        "rotation",
        "other interval",
        "no reply",
        "late reply",
        "wrong peer",
        "named",
        "irregular",
        "reused port",
        "duplicate peer",
        "low port",
        "bad record",
        "after pe",
        "no pe",
        "same server",
        "changed size",
        "old pe",
        "longer run",
    ] {
        let single = matches!(
            case,
            "after pe" | "no pe" | "same server" | "changed size" | "old pe" | "longer run"
        );
        let mut input = if single && case != "no pe" {
            downloaded_pe()
        } else {
            header()
        };
        let count = if case == "longer run" { 4 } else { 3 };
        for i in 0..count {
            let mut time = 20 + i * if case == "other interval" { 253 } else { 97 };
            if case == "old pe" {
                time += 3600;
            }
            if case == "irregular" && i == 2 {
                time += 31;
            }
            let port = if case == "reused port" {
                45000
            } else {
                45000 + i as u16
            };
            let peer = if single {
                (
                    if case == "same server" {
                        SERVER
                    } else {
                        [203, 0, 113, 75]
                    },
                    8443,
                )
            } else {
                let id = if case == "duplicate peer" { i % 2 } else { i };
                let service = if case == "low port" {
                    443
                } else {
                    6200 + i as u16
                };
                ([203, 0, 113, 20 + id as u8], service)
            };
            let name = if case == "named" { "sync.example" } else { "" };
            tcp_data(&mut input, time, 1, port, peer, false, &hello(name));
            if single && i == 0 {
                tcp_data(
                    &mut input,
                    time,
                    1,
                    port,
                    peer,
                    true,
                    b"unclassified fragment",
                );
            }
            let record = [23, 3, 3, 0, 3, 4, 5, 6];
            tcp_data(&mut input, time + 1, 100, port, peer, false, &record);
            if case == "no reply" && i == 1 {
                continue;
            }
            let server = if case == "wrong peer" && i == 1 {
                (SERVER, peer.1)
            } else {
                peer
            };
            let mut reply = record.to_vec();
            if case == "bad record" {
                reply[4] += 1;
            }
            if case == "changed size" && i == 1 {
                reply[4] += 1;
                reply.push(0);
            }
            let delay = if case == "late reply" { 4 } else { 2 };
            tcp_data(&mut input, time + delay, 500, port, server, true, &reply);
            tcp_data(&mut input, time + delay, 500, port, server, true, &reply);
        }
        let a = analyze(&input[..]).unwrap();
        let hits: Vec<_> = a
            .findings
            .iter()
            .filter(|f| {
                matches!(
                    f.rule,
                    Rule::RotatingTlsCheckins { .. } | Rule::PeTlsCheckins { .. }
                )
            })
            .collect();
        let expected = matches!(case, "rotation" | "other interval" | "after pe");
        assert_eq!(hits.len(), usize::from(expected), "{case}");
        if case == "longer run" {
            assert!(
                a.findings
                    .iter()
                    .any(|h| matches!(h.rule, Rule::TlsCheckins { .. }))
            );
        }
        if let [hit] = hits.as_slice() {
            assert!(hit.priority());
            assert_eq!(matches!(hit.rule, Rule::PeTlsCheckins { .. }), single);
            assert_eq!(
                hit.filter(),
                if single {
                    "frame.number in {1, 2, 3, 5, 6, 8, 9, 10, 12, 13, 14}"
                } else {
                    "frame.number in {1, 2, 3, 5, 6, 7, 9, 10, 11}"
                }
            );
            assert!(
                !a.findings
                    .iter()
                    .any(|f| matches!(f.rule, Rule::TlsRotation))
            );
        }
    }
}

#[test]
fn cleartext_device_metadata_is_detected_without_exposing_query_values() {
    for (query, expected) in [
        ("inventory=(SECRET-PC)-[Windows11Pro(64bits)]", true),
        ("os=Linux&hostname=SECRET", true),
        ("mac=00:01:02:03:04:05&osname=macOS", true),
        ("os=Windows%2011&mac=00-01-02-03-04-05", true),
        ("os=Windows%2011", false),
        ("hostname=SECRET", false),
        ("mac=00-01-02-0Z-04-05&os=Linux", false),
        ("mac=00-01-02-03:04:05&os=Linux", false),
        ("search=Windows11Pro(64bits)", false),
        ("q=(SECRET-PC)-[Windows10]", false),
    ] {
        let mut input = header();
        let req = format!("GET /inventory?{query} HTTP/1.1\r\nHost: example.test\r\n\r\n");
        http_packet(&mut input, 1, 1, req.as_bytes());
        http_packet(&mut input, 2, 1, req.as_bytes());
        let a = analyze(&input[..]).unwrap();
        assert_eq!(a.findings.len(), usize::from(expected), "{query}");
        if expected {
            assert!(matches!(a.findings[0].rule, Rule::DeviceProfile));
            assert_eq!(a.findings[0].filter(), "frame.number in {1}");
        }
        let mut report = Vec::new();
        report::write_html(&mut report, &a, false).unwrap();
        report::write_summary(&mut report, &a).unwrap();
        let report = String::from_utf8(report).unwrap();
        for private in [query, "SECRET", "00:01:02", "00-01-02"] {
            assert!(!report.contains(private));
        }
    }
}

#[test]
fn short_http_replies_need_contiguous_bytes_and_a_valid_end() {
    for case in [
        "length",
        "close",
        "inline fin",
        "retry",
        "gap",
        "truncated",
        "missing fin",
        "oversize",
        "other port",
        "late",
        "gzip",
        "duplicate length",
        "reset",
    ] {
        let mut input = header();
        let framing = match case {
            "length" | "retry" => "Content-Length: 4",
            "truncated" => "Content-Length: 5",
            "gzip" => "Connection: close\r\nContent-Encoding: gzip",
            "duplicate length" => "Connection: close\r\nContent-Length: 4\r\nContent-Length: 4",
            _ => "Connection: close",
        };
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{framing}\r\n\r\n");
        let peer = (SERVER, 8181);
        let mut seq = 100;
        if case != "inline fin" {
            tcp_data(&mut input, 0, seq, 40000, peer, true, response.as_bytes());
            seq += response.len() as u32 + u32::from(case == "gap");
            let body = if case == "oversize" {
                &[b'x'; 65][..]
            } else {
                b"test"
            };
            let port = if case == "other port" { 40001 } else { 40000 };
            tcp_data(&mut input, 1, seq, port, peer, true, body);
            if case == "retry" {
                tcp_data(&mut input, 1, seq, port, peer, true, body);
            }
            seq += body.len() as u32;
        }
        if case != "missing fin" {
            let mut bytes = Vec::new();
            let b = PacketBuilder::ethernet2([4; 6], [2; 6])
                .ipv4(SERVER, CLIENT, 64)
                .tcp(8181, 40000, seq, 8192)
                .ack(1);
            let b = if case == "reset" { b.rst() } else { b.fin() };
            let data = if case == "inline fin" {
                response + "test"
            } else {
                String::new()
            };
            b.write(&mut bytes, data.as_bytes()).unwrap();
            append(&mut input, if case == "late" { 3 } else { 1 }, 0, &bytes);
        }
        let a = analyze(&input[..]).unwrap();
        let beacontrail::Message::Response {
            small_html,
            body_end,
            ..
        } = a.activity[0].message
        else {
            panic!("missing HTTP response");
        };
        let valid = matches!(case, "length" | "close" | "inline fin" | "retry");
        assert_eq!(small_html, valid.then_some(4), "{case}");
        assert_eq!(
            body_end,
            match case {
                "length" | "retry" => Some(2),
                "close" => Some(3),
                _ => None,
            },
            "{case}"
        );
    }
}

#[test]
fn checkins_link_a_download_and_upload_only_with_consistent_peer_evidence() {
    for case in [
        "ok",
        "other service",
        "no download",
        "unrelated post",
        "one server",
        "broken form",
        "same length",
        "stale",
        "wrong size",
        "error",
        "same port",
        "short query",
        "no upload",
    ] {
        let mut input = header();
        if case != "no download" {
            http_packet(
                &mut input,
                0,
                1,
                b"GET /release HTTP/1.1\r\nHost: downloads.test\r\n\r\n",
            );
            http_packet(&mut input, 1, 1, b"HTTP/1.1 200 OK\r\nContent-Type: application/x-msdownload\r\nContent-Length: 1\r\n\r\nx");
        }
        for i in 0..7u16 {
            let t = u32::from(i) * 3 + if case == "stale" { 121 } else { 5 };
            let upload = i == 3 && case != "no upload";
            let host = match case {
                "other service" => "different.invalid",
                "unrelated post" if upload => "other.test",
                _ => "service.test",
            };
            let peer = (
                [
                    203,
                    0,
                    113,
                    if i < 2 || case == "one server" { 4 } else { 8 },
                ],
                9090,
            );
            let port = 43000 + if case == "same port" { 0 } else { i };
            let request = if upload {
                let end = if case == "broken form" {
                    "wrong"
                } else {
                    "part-1"
                };
                let body = format!(
                    "--part-1\r\nContent-Disposition: form-data; name=\"secret\"\r\n\r\nPRIVATE_FORM_VALUE\r\n--{end}--"
                );
                format!(
                    "POST /data HTTP/1.1\r\nHost: {host}\r\nContent-Type: multipart/form-data; boundary=part-1\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            } else {
                let n = match case {
                    "same length" => 10,
                    "short query" => 1,
                    _ => 10 + i as usize,
                };
                format!(
                    "GET /status?key={} HTTP/1.1\r\nHost: {host}\r\n\r\n",
                    "private".repeat(n)
                )
            };
            tcp_data(&mut input, t, 1, port, peer, false, request.as_bytes());
            let status = if case == "error" && i == 6 { 404 } else { 200 };
            let body = if case == "wrong size" && i == 6 {
                "long"
            } else {
                "ok"
            };
            let reply = format!(
                "HTTP/1.1 {status} Reply\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            tcp_data(&mut input, t + 1, 1, port, peer, true, reply.as_bytes());
        }
        let a = analyze(&input[..]).unwrap();
        let hit = a
            .findings
            .iter()
            .find(|h| matches!(h.rule, Rule::UploadCallback { peers: 2, bytes: 2 }));
        assert_eq!(
            hit.is_some(),
            matches!(case, "ok" | "other service"),
            "{case}"
        );
        if let Some(hit) = hit {
            assert!(hit.priority());
            assert_eq!(hit.evidence().len(), 16);
            let mut out = Vec::new();
            report::write_summary(&mut out, &a).unwrap();
            report::write_html(&mut out, &a, false).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains(&hit.filter()) && text.contains(hit.title()));
            assert!(
                !text.contains("private")
                    && !text.contains("secret")
                    && !text.contains("PRIVATE_FORM_VALUE")
            );
        }
    }
}
