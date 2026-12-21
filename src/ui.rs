use beacontrail::{Analysis, Finding, Protocol, Rule, Stats};
use ratatui::{
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    prelude::*,
    widgets::{Block, Borders, Paragraph, Wrap},
};
use std::{io, time::Duration};

const BG: Color = Color::Rgb(7, 10, 14);
const SELECTION: Color = Color::Rgb(19, 39, 51);
const LINE: Color = Color::Rgb(57, 74, 92);
const DIM: Color = Color::Rgb(146, 163, 183);
const TEXT: Color = Color::Rgb(225, 233, 243);
const MINT: Color = Color::Rgb(94, 226, 196);
const BLUE: Color = Color::Rgb(125, 187, 255);
const GOLD: Color = Color::Rgb(255, 203, 114);
const CORAL: Color = Color::Rgb(255, 137, 125);

#[derive(Default)]
struct View {
    tab: usize,
    activity: usize,
    pair: usize,
    finding: usize,
    packet: usize,
    evidence: usize,
}

impl View {
    fn evidence_target(&self, data: &Analysis) -> Option<(usize, usize)> {
        let p = data
            .findings
            .get(self.finding)?
            .evidence()
            .get(self.evidence)?
            .packet;
        if let Some(index) = data.activity_index(p) {
            return Some((2, index));
        }
        data.packets
            .binary_search_by_key(&p.frame, |row| row.frame)
            .ok()
            .map(|i| (1, i))
    }
}

pub fn run(data: &Analysis, demo: bool) -> io::Result<()> {
    let mut terminal = ratatui::try_init()?;
    let result = interact(&mut terminal, data, demo);
    let restore = ratatui::try_restore();
    result.and(restore)
}

fn interact(
    terminal: &mut ratatui::DefaultTerminal,
    data: &Analysis,
    demo: bool,
) -> io::Result<()> {
    let mut view = View::default();
    loop {
        terminal.draw(|frame| draw(frame, data, &view, demo))?;
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return Ok(()),
            KeyCode::Tab => view.tab = (view.tab + 1) % 4,
            KeyCode::BackTab => view.tab = (view.tab + 3) % 4,
            KeyCode::Char('1') => view.tab = 0,
            KeyCode::Char('2') => view.tab = 1,
            KeyCode::Char('3') => view.tab = 2,
            KeyCode::Char('4') => view.tab = 3,
            KeyCode::Enter if view.tab == 0 => {
                if let Some((tab, index)) = view.evidence_target(data) {
                    view.tab = tab;
                    if tab == 2 {
                        view.activity = index;
                    } else {
                        view.packet = index;
                    }
                }
            }
            KeyCode::Left | KeyCode::Right if view.tab == 0 && !data.findings.is_empty() => {
                let len = data.findings.len();
                let step = if key.code == KeyCode::Left {
                    len - 1
                } else {
                    1
                };
                view.finding = (view.finding + step) % len;
                view.evidence = 0;
            }
            code => {
                let (cursor, len) = if view.tab == 3 {
                    (&mut view.pair, data.conversations.len())
                } else if view.tab == 2 {
                    (&mut view.activity, data.activity.len())
                } else if view.tab == 1 {
                    (&mut view.packet, data.packets.len())
                } else if let Some(hit) = data.findings.get(view.finding) {
                    (&mut view.evidence, hit.evidence().len())
                } else {
                    (&mut view.pair, data.conversations.len())
                };
                let last = len.saturating_sub(1);
                *cursor = match code {
                    KeyCode::Down | KeyCode::Char('j') => (*cursor + 1).min(last),
                    KeyCode::Up | KeyCode::Char('k') => cursor.saturating_sub(1),
                    KeyCode::Home => 0,
                    KeyCode::End => last,
                    KeyCode::PageDown => (*cursor + 10).min(last),
                    KeyCode::PageUp => cursor.saturating_sub(10),
                    _ => *cursor,
                };
            }
        }
    }
}

fn clock(time: Duration) -> String {
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        time.as_secs() / 3600,
        time.as_secs() / 60 % 60,
        time.as_secs() % 60,
        time.subsec_millis()
    )
}

fn panel(title: &str) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(LINE)
        .title_style(TEXT)
        .title(format!(" {title} "))
}

fn draw(frame: &mut Frame, data: &Analysis, view: &View, demo: bool) {
    let area = frame.area();
    frame.render_widget(Block::new().bg(BG).fg(TEXT), area);
    if area.width < 80 || area.height < 24 {
        frame.render_widget(
            Paragraph::new("BeaconTrail · Resize to at least 80 × 24 or press q to quit.")
                .wrap(Wrap::default()),
            area,
        );
        return;
    }
    let area = area.inner(Margin::new(1, 0));
    let bar_height = if area.height < 30 { 1 } else { 2 };
    let [header, overview, nav, body, footer] = Layout::vertical([
        Constraint::Length(bar_height),
        Constraint::Length(if data.stats.icmp > 0 { 6 } else { 5 }),
        Constraint::Length(bar_height),
        Constraint::Min(0),
        Constraint::Length(bar_height),
    ])
    .areas(area);
    let context = if let Some(ml) = &data.stats.ml {
        if ml.scored == [0; 3] {
            "  /  ML · no windows scored".into()
        } else {
            format!("  /  ML · {} shown / {} unusual", ml.shown, ml.outliers)
        }
    } else if data.stats.indicators > 0 {
        format!("  /  Watchlist · {}", data.stats.indicators)
    } else {
        "  /  Network traffic analysis".into()
    };
    let brand = Line::from(vec![
        " ▂▅█▃ ".fg(MINT),
        "BEACONTRAIL".bold(),
        context.fg(DIM),
    ]);
    let status = if data.stats.segments_limited {
        "TCP CHECKS LIMITED   "
    } else if demo {
        "SYNTHETIC DEMO   "
    } else if data.stats.raw_ip {
        "RAW IP PCAP   "
    } else {
        "ETHERNET PCAP   "
    };
    frame.render_widget(brand, header);
    frame.render_widget(
        Line::from(vec![status.fg(DIM), "● OFFLINE ".fg(MINT)]).right_aligned(),
        header,
    );
    overview_panel(frame, overview, &data.stats);
    let tabs = [
        ("Findings", data.findings.len()),
        ("Packets", data.packets.len()),
        ("Activity", data.activity.len()),
        ("Peers", data.conversations.len()),
    ];
    let mut line = Line::default();
    for (index, (name, count)) in tabs.into_iter().enumerate() {
        let n = index + 1;
        let label = if area.width >= 94 {
            format!(" [{n}] {name} ({count}) ")
        } else {
            format!(" {n} {name} {count} ")
        };
        line.push_span(" ");
        line.push_span(if index == view.tab {
            label.fg(BG).bg(MINT).bold()
        } else {
            label.fg(DIM)
        });
    }
    frame.render_widget(line, nav);
    if view.tab == 3 {
        conversations(frame, body, data, view.pair);
    } else if view.tab == 2 {
        activity(frame, body, data, view.activity);
    } else if view.tab == 1 {
        packets(frame, body, data, view.packet);
    } else if let Some(hit) = data.findings.get(view.finding) {
        finding(frame, body, data, hit, view);
    } else {
        let [notice, table] =
            Layout::vertical([Constraint::Length(5), Constraint::Fill(1)]).areas(body);
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(" No matching patterns").fg(GOLD).bold(),
                Line::from(format!(
                    " {}",
                    clipped(data.coverage_note(), usize::from(notice.width - 4))
                ))
                .fg(DIM),
                Line::from(" Press 3 to review activity or 4 to inspect the largest conversations"),
            ])
            .block(panel("Findings")),
            notice,
        );
        conversation_table(frame, table, data, view.pair);
    }
    let control = if view.tab != 0 {
        "Home/End  jump"
    } else if data.findings.is_empty() {
        "4  inspect peers"
    } else if view.evidence_target(data).is_some() {
        "← →  finding    Enter  inspect"
    } else {
        "← →  finding"
    };
    frame.render_widget(
        Line::from(vec![
            " Tab ".fg(MINT),
            "switch view   ".fg(DIM),
            control.fg(TEXT),
            "    ↑ ↓ ".fg(MINT),
            "row    ".fg(DIM),
            "q ".fg(MINT),
            "quit".fg(DIM),
        ]),
        footer,
    );
}

fn overview_panel(frame: &mut Frame, area: Rect, s: &Stats) {
    let [left, right] = Layout::horizontal([Constraint::Percentage(48), Constraint::Fill(1)])
        .spacing(1)
        .areas(area);
    let rows = vec![
        Line::from(vec![
            " Frames  ".fg(DIM),
            format!("{:<10}", s.frames).bold(),
            " IPs  ".fg(DIM),
            s.hosts.to_string().fg(TEXT),
        ]),
        Line::from(vec![" Elapsed ".fg(DIM), clock(s.duration()).fg(TEXT)]),
        Line::from(vec![
            " SYNs    ".fg(DIM),
            format!("{:<10}", s.attempts).fg(TEXT),
            " Replies  ".fg(DIM),
            s.replies.to_string().fg(MINT),
        ]),
    ];
    frame.render_widget(Paragraph::new(rows).block(panel("Capture")), left);
    let width = right.width.saturating_sub(19) as usize;
    let rows = [
        ("TCP", s.tcp, BLUE),
        ("UDP", s.udp, MINT),
        ("ICMP", s.icmp, TEXT),
        ("Skip", s.skipped(), GOLD),
    ]
    .into_iter()
    .filter(|(label, count, _)| *label != "ICMP" || *count > 0)
    .map(|(label, count, color)| {
        let filled = (count as f64 / s.frames.max(1) as f64 * width as f64).round() as usize;
        Line::from(vec![
            format!(" {label:<5}").fg(color),
            "█".repeat(filled).fg(color),
            "░".repeat(width - filled).fg(LINE),
            format!("{count:>9}").fg(TEXT),
        ])
    });
    frame.render_widget(
        Paragraph::new(rows.collect::<Vec<_>>()).block(panel("Protocol mix")),
        right,
    );
}

fn finding(frame: &mut Frame, area: Rect, data: &Analysis, hit: &Finding, view: &View) {
    let accent = if !hit.priority() && !matches!(hit.rule, Rule::Sweep) {
        GOLD
    } else {
        CORAL
    };
    let title = format!(
        "{:02} / {:02}   {}{}",
        view.finding + 1,
        data.findings.len(),
        if hit.priority() { "PRIORITY  ·  " } else { "" },
        hit.title()
    );
    let route = format!(" {}", hit.route());

    let detail_height = if route.chars().count() > usize::from(area.width - 2) {
        8
    } else {
        7
    };
    let filter_text = hit.filter();
    let filter_width = usize::from(area.width - 4);
    // Leave room for a frame number pushed to the next line by word wrapping.
    let filter_lines = filter_text.len().div_ceil(filter_width - 11);
    let filter_height = (filter_lines as u16 + 2).min(area.height - detail_height - 3);
    let [details, table, filter] = Layout::vertical([
        Constraint::Length(detail_height),
        Constraint::Fill(1),
        Constraint::Length(filter_height),
    ])
    .areas(area);
    let rows = vec![
        Line::from(route).bold(),
        Line::from(vec![
            " Observed  ".fg(DIM),
            clipped(&hit.measurement(), usize::from(area.width - 14)).fg(accent),
        ]),
        Line::from(vec![
            format!(" {:<10}", hit.threshold_label()).fg(DIM),
            hit.threshold().fg(TEXT),
        ]),
        Line::from(vec![" Review    ".fg(DIM), hit.guidance().fg(TEXT)]),
        timeline(hit, details.width as usize - 4, view.evidence, accent),
    ];
    frame.render_widget(
        Paragraph::new(rows)
            .wrap(Wrap { trim: false })
            .block(panel(&title).title_style(accent)),
        details,
    );
    let multi_host = matches!(
        hit.rule,
        Rule::MailFanout | Rule::TcpFanout | Rule::SmbBurst
    );
    let rows = hit.evidence().iter().enumerate().map(|(i, a)| {
        if !hit.is_syn() || multi_host {
            let p = a.packet;
            let detail = if matches!(
                hit.rule,
                Rule::PostRotation { .. }
                    | Rule::BinaryRotation { .. }
                    | Rule::RejectedPolling { .. }
                    | Rule::DownloadCallback
                    | Rule::UploadCallback { .. }
                    | Rule::BinaryCallback
                    | Rule::HexCheckins { .. }
                    | Rule::PeCallbackPorts
                    | Rule::PeTlsCallback
                    | Rule::PeHttpCallback
                    | Rule::PeTlsCheckins { .. }
                    | Rule::RotatingTlsCheckins { .. }
                    | Rule::PeBinaryPosts { .. }
                    | Rule::PageRedirect
            ) {
                let peer = if p.src.ip() == hit.first().src.ip() {
                    p.dst
                } else {
                    p.src
                };
                format!("{peer} · {}", data.detail(hit, a))
            } else if matches!(
                hit.rule,
                Rule::Anomaly { service: false, .. }
                    | Rule::MailFanout
                    | Rule::TcpFanout
                    | Rule::SmbBurst
                    | Rule::BinaryFanout
                    | Rule::FormFanout
                    | Rule::TlsRotation
                    | Rule::TlsCycle { .. }
                    | Rule::HttpCycle { .. }
                    | Rule::ChangingSni
                    | Rule::RepeatedUpload { .. }
                    | Rule::PairedUploads { .. }
            ) {
                format!("{} · {}", p.endpoints().1, data.detail(hit, a))
            } else if matches!(
                hit.rule,
                Rule::Heartbeat { .. } | Rule::Reconnect { .. } | Rule::RatFraming
            ) {
                format!("{} B · {} → {}", p.payload_len, p.src, p.dst)
            } else if p.protocol == Protocol::Udp && data.activity_index(p).is_none() {
                format!("{} → {} · {} B", p.src, p.dst, p.length)
            } else {
                data.detail(hit, a)
            };
            return Line::from(vec![
                format!("{:<9}", p.frame).fg(BLUE),
                format!("{:<15}", clock(p.time - data.stats.start)).fg(DIM),
                clipped(&detail, usize::from(table.width - 28)).fg(TEXT),
            ]);
        }
        let gap = if i == 0 {
            "—".to_string()
        } else {
            format!(
                "{:.3}",
                (a.packet.time - hit.evidence()[i - 1].packet.time).as_secs_f64()
            )
        };
        let reply = match a.reply {
            Some(n) => format!("#{n}").fg(MINT),
            None => "unseen".fg(DIM),
        };
        if matches!(hit.rule, Rule::Unanswered { .. }) {
            return Line::from(vec![
                format!("{:<9}", a.packet.frame).fg(BLUE),
                format!(
                    "{:<16}{:<11}{:<10}{}",
                    clock(a.packet.time - data.stats.start),
                    gap,
                    a.packet.src.port(),
                    a.packet.dst
                )
                .fg(TEXT),
            ]);
        }
        Line::from(vec![
            format!("{:<9}", a.packet.frame).fg(BLUE),
            format!(
                "{:<16}{:<11}{:<10}{:<10}",
                clock(a.packet.time - data.stats.start),
                gap,
                a.packet.src.port(),
                a.packet.dst.port()
            )
            .into(),
            reply,
        ])
    });
    let heading = if matches!(hit.rule, Rule::Unanswered { .. }) {
        "Frame    Elapsed         Gap (s)    Src port  Destination"
    } else if hit.is_syn() && !multi_host {
        "Frame    Elapsed         Gap (s)    Src port  Dst port  SYN-ACK"
    } else {
        "Frame    Elapsed        Observed evidence"
    };
    render_table(frame, table, heading, rows, view.evidence);
    let filter_body = if filter_lines + 2 > usize::from(filter.height) {
        "Use --summary for the full frame filter.".to_string()
    } else {
        filter_text
    };
    frame.render_widget(
        Paragraph::new(filter_body)
            .fg(BLUE)
            .wrap(Wrap { trim: true })
            .block(
                panel(&format!("Wireshark · {}", hit.filter_label()))
                    .padding(ratatui::widgets::Padding::horizontal(1)),
            ),
        filter,
    );
}

fn timeline(hit: &Finding, width: usize, current: usize, accent: Color) -> Line<'static> {
    let span = hit.span().as_secs_f64();
    let mut cells = vec!["─".fg(LINE); width];
    for (i, a) in hit.evidence().iter().enumerate() {
        let elapsed = (a.packet.time - hit.first().time).as_secs_f64();
        let x = if span > 0.0 {
            (elapsed / span * (width - 1) as f64).round() as usize
        } else {
            0
        };
        if i == current {
            cells[x] = "◆".fg(TEXT);
        } else if cells[x].content != "◆" {
            cells[x] = "●".fg(accent);
        }
    }
    cells.insert(0, " ".into());
    Line::from(cells)
}

fn render_table<'a>(
    frame: &mut Frame,
    area: Rect,
    heading: &'a str,
    rows: impl Iterator<Item = Line<'a>>,
    cursor: usize,
) {
    let visible = area.height.saturating_sub(1) as usize;
    let first = cursor.saturating_sub(visible.saturating_sub(1));
    let mut lines = vec![Line::from(format!("   {heading}")).fg(DIM)];
    for (index, mut row) in rows.enumerate().skip(first).take(visible) {
        if index == cursor {
            row.spans.insert(0, " ▸ ".fg(MINT));
            row = row.bg(SELECTION).bold();
        } else {
            row.spans.insert(0, "   ".into());
        }
        lines.push(row);
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn clipped(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.into();
    }
    let mut result: String = text.chars().take(width.saturating_sub(1)).collect();
    result.push('…');
    result
}

fn activity(frame: &mut Frame, area: Rect, data: &Analysis, cursor: usize) {
    if data.activity.is_empty() {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from("No supported application messages decoded.").fg(TEXT),
                Line::from("Encrypted and split messages can limit visibility.").fg(DIM),
            ])
            .centered()
            .block(panel("Application activity")),
            area,
        );
        return;
    }
    let [table, detail] =
        Layout::vertical([Constraint::Fill(1), Constraint::Length(9)]).areas(area);
    let rows = data.activity.iter().map(|a| {
        let p = a.packet;
        let color = match a.message.label() {
            "HTTP" => BLUE,
            "DNS" => GOLD,
            _ => MINT,
        };
        Line::from(vec![
            format!("{:<8}", p.frame).fg(DIM),
            format!("{:<15}", clock(p.time - data.stats.start)).fg(TEXT),
            format!("{:<7}", a.message.label()).fg(color),
            clipped(&a.message.detail(), usize::from(table.width - 34)).fg(TEXT),
        ])
    });
    render_table(
        frame,
        table,
        "Frame   Elapsed        Proto  Observed metadata",
        rows,
        cursor,
    );
    let a = &data.activity[cursor];
    let p = a.packet;
    let lines = vec![
        Line::from(format!(" {} → {}", p.src, p.dst)).fg(TEXT),
        Line::from(format!(" {}", a.message.detail())).fg(MINT),
        Line::from(format!(" frame.number == {}", p.frame)).fg(BLUE),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(panel("Selected event · metadata")),
        detail,
    );
}

fn short_ip(ip: std::net::IpAddr) -> String {
    let addr = ip.to_string();
    if addr.len() > 16 {
        format!("{}…{}", &addr[..7], &addr[addr.len() - 8..])
    } else {
        addr
    }
}

fn conversation_table(frame: &mut Frame, area: Rect, data: &Analysis, cursor: usize) {
    if data.conversations.is_empty() {
        frame.render_widget(
            Paragraph::new(" No decoded TCP, UDP or ICMP packets. See [2] for skipped records.")
                .fg(DIM),
            area,
        );
        return;
    }
    let rows = data.conversations.iter().map(|pair| {
        Line::from(vec![
            format!("{:<17}{:<17}", short_ip(pair.a), short_ip(pair.b)).fg(TEXT),
            format!("{:<6}", pair.transport).fg(BLUE),
            format!("{:>10}{:>15}", pair.packets, pair.bytes()).fg(TEXT),
        ])
    });
    render_table(
        frame,
        area,
        "Peer A           Peer B           Proto    Packets     Wire bytes",
        rows,
        cursor,
    );
}

fn conversations(frame: &mut Frame, area: Rect, data: &Analysis, cursor: usize) {
    let [table, detail] =
        Layout::vertical([Constraint::Fill(1), Constraint::Length(9)]).areas(area);
    conversation_table(frame, table, data, cursor);
    let Some(pair) = data.conversations.get(cursor) else {
        return;
    };
    let limit = if data.stats.conversations_limited {
        " · first 100,000 pairs only"
    } else {
        ""
    };
    let title = format!(
        "Conversation {} / {} · all ports{limit}",
        cursor + 1,
        data.conversations.len()
    );
    let lines = vec![
        Line::from(format!(" A  {}    B  {}", pair.a, pair.b)).fg(TEXT),
        Line::from(format!(
            " A → B   {} B     B → A   {} B",
            pair.from_a, pair.from_b
        ))
        .fg(MINT),
        Line::from(format!(" {}", pair.filter())).fg(BLUE),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(panel(&title)),
        detail,
    );
}

fn packets(frame: &mut Frame, area: Rect, data: &Analysis, cursor: usize) {
    let [table, detail] =
        Layout::vertical([Constraint::Fill(1), Constraint::Length(6)]).areas(area);
    let rows = data.packets.iter().map(|p| {
        let (name, flag, color) = match p.protocol {
            Protocol::Tcp(flag) => ("TCP", flag, BLUE),
            Protocol::Udp => ("UDP", "DATAGRAM", MINT),
            Protocol::Icmp { .. } => ("ICMP", "", TEXT),
            Protocol::Fragment => ("IP", "FRAGMENT", TEXT),
        };
        Line::from(vec![
            format!("{:<8}", p.frame).fg(DIM),
            format!(
                "{:<15}{:<17}{:<17}",
                clock(p.time - data.stats.start),
                short_ip(p.src.ip()),
                short_ip(p.dst.ip())
            )
            .into(),
            format!("{name:<6}{flag}").fg(color),
        ])
    });
    render_table(
        frame,
        table,
        "Frame   Elapsed        Source           Destination      Proto Flag",
        rows,
        cursor,
    );
    let s = &data.stats;
    let mut info = vec![
        Line::from(format!(
            " Preview  {} of {} decoded records",
            data.packets.len(),
            s.tcp + s.udp + s.icmp
        ))
        .fg(DIM),
    ];
    if let Some(p) = data.packets.get(cursor) {
        let (src, dst) = p.endpoints();
        let kind = match p.protocol {
            Protocol::Icmp { kind, code } => format!(" · type {kind} code {code}"),
            _ => String::new(),
        };
        info.push(
            Line::from(format!(
                " #{}  {src} → {dst}{kind}  ·  {} bytes on wire",
                p.frame, p.length
            ))
            .fg(TEXT),
        );
    }
    info.push(
        Line::from(format!(
            " Skipped  {} malformed · {} fragmented · {} unsupported",
            s.malformed, s.fragments, s.unsupported
        ))
        .fg(DIM),
    );
    frame.render_widget(
        Paragraph::new(info)
            .wrap(Wrap::default())
            .block(panel("Packet detail")),
        detail,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn screen(view: &View, width: u16, height: u16) -> String {
        let data = beacontrail::analyze(&beacontrail::demo::capture()[..]).unwrap();
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| draw(f, &data, view, true)).unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    #[test]
    fn displays_evidence_and_the_selected_packet_at_minimum_size() {
        let mut view = View::default();
        let first = screen(&view, 80, 24);
        assert!(first.contains("Possible C2 beaconing"));
        assert!(first.contains("60.00 s mean gap"));
        view.finding = 1;
        view.evidence = 19;
        let scan = screen(&view, 80, 24);
        assert!(scan.contains("Possible port scan"));
        assert!(scan.contains("▸ 35"));
        assert!(scan.contains("34, 35}"));
        view.tab = 1;
        view.packet = 61;
        let packets = screen(&view, 80, 24);
        assert!(packets.contains("#62"));
        assert!(packets.contains("Packet detail"));
        view.tab = 2;
        let activity = screen(&view, 80, 24);
        assert!(activity.contains("status.test · A query"));
        assert!(activity.contains("frame.number == 4"));
        view.tab = 3;
        let peers = screen(&view, 80, 24);
        assert!(peers.contains("Conversation 1 / 3"));
        assert!(peers.contains("udp && ((ip.src"));
        assert!(screen(&view, 60, 15).contains("Resize"));
    }
}
