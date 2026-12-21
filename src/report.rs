use crate::{Analysis, Stats};
use std::io::{self, Write};

const TOP_PAIRS: usize = 10;

fn count(n: usize, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

fn conversation_title(analysis: &Analysis) -> String {
    let count = analysis.conversations.len();
    let limit = if analysis.stats.conversations_limited {
        " retained · limit reached"
    } else {
        ""
    };
    format!(
        "Largest conversations · {} of {count}{limit}",
        count.min(TOP_PAIRS)
    )
}

fn summary(s: &Stats) -> String {
    let mut text = format!(
        "{} frames  ·  {} IPs  ·  {:.3} s  ·  {} TCP  ·  {} UDP  ·  {} ICMP  ·  {}\n{} TCP attempts  ·  {} SYN-ACK replies  ·  {} skipped ({} malformed, {} fragmented, {} unsupported)",
        s.frames,
        s.hosts,
        s.duration().as_secs_f64(),
        s.tcp,
        s.udp,
        s.icmp,
        if s.raw_ip { "Raw IP" } else { "Ethernet" },
        s.attempts,
        s.replies,
        s.skipped(),
        s.malformed,
        s.fragments,
        s.unsupported
    );
    if s.indicators > 0 {
        text.push_str(&format!(
            "\nLocal watchlist  ·  {} checked",
            count(s.indicators, "indicator")
        ));
    }
    if let Some(ml) = &s.ml {
        text.push('\n');
        text.push_str(&ml.summary());
        if s.fragments > 0 {
            text.push_str(
                "\nML counts IP fragments in host windows only. Transport decoding skips them.",
            );
        }
    }
    if s.segments_limited {
        text.push_str("\nTCP exchange checks limited to the first 500,000 eligible segments.");
    }
    text
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn write_summary(mut out: impl Write, analysis: &Analysis) -> io::Result<()> {
    writeln!(
        out,
        "BEACONTRAIL  /  Offline capture review\n{}",
        summary(&analysis.stats)
    )?;
    writeln!(
        out,
        "{}  ·  {}  ·  {}{}",
        count(analysis.findings.len(), "finding"),
        count(analysis.activity.len(), "application event"),
        count(analysis.conversations.len(), "conversation"),
        if analysis.stats.conversations_limited {
            " (limited)"
        } else {
            ""
        }
    )?;
    if analysis.findings.is_empty() {
        writeln!(out, "\nNo matching patterns. {}", analysis.coverage_note())?;
    }
    for hit in &analysis.findings {
        let elapsed = (hit.first().time - analysis.stats.start).as_secs_f64();
        writeln!(
            out,
            "\n[+{elapsed:.3}s] {}{}  ·  {}",
            if hit.priority() { "PRIORITY  " } else { "" },
            hit.title(),
            hit.route()
        )?;
        writeln!(
            out,
            "  {}\n  {:<8}{}\n  Review  {}\n  {}  ·  {}",
            hit.measurement(),
            hit.threshold_label(),
            hit.threshold(),
            hit.guidance(),
            hit.filter_label(),
            hit.filter()
        )?;
        for evidence in hit.evidence() {
            let p = evidence.packet;
            let (src, dst) = p.endpoints();
            writeln!(
                out,
                "  #{:<7} +{:.3}s  {src} → {dst}  {}",
                p.frame,
                (p.time - analysis.stats.start).as_secs_f64(),
                analysis.detail(hit, evidence)
            )?;
        }
    }
    if !analysis.activity.is_empty() {
        writeln!(
            out,
            "\nACTIVITY  ·  first {} of {}",
            analysis.activity.len().min(30),
            analysis.activity.len()
        )?;
        for a in analysis.activity.iter().take(30) {
            writeln!(
                out,
                "  #{:<7} {:<5} {} → {}  {}",
                a.packet.frame,
                a.message.label(),
                a.packet.src.ip(),
                a.packet.dst.ip(),
                a.message.detail()
            )?;
        }
    }
    if !analysis.conversations.is_empty() {
        writeln!(out, "\n{}", conversation_title(analysis))?;
        for c in analysis.conversations.iter().take(TOP_PAIRS) {
            writeln!(
                out,
                "  {}  {} ↔ {}  {} packets  {} B →  {} B ←",
                c.transport, c.a, c.b, c.packets, c.from_a, c.from_b
            )?;
        }
    }
    out.flush()
}

// Treat all capture-derived text as untrusted, including sanitized metadata.
pub fn write_html(mut out: impl Write, analysis: &Analysis, demo: bool) -> io::Result<()> {
    writeln!(out, "{}", include_str!("report.html"))?;
    if demo {
        writeln!(out, "<strong>SYNTHETIC DEMO</strong>")?;
    }
    writeln!(out, "<pre>{}</pre>", summary(&analysis.stats))?;
    writeln!(
        out,
        r##"<nav aria-label="Report sections"><a href="#findings">Findings <b>{}</b></a><a href="#activity">Activity <b>{}</b></a><a href="#peers">Conversations <b>{}</b>{}</a></nav>"##,
        analysis.findings.len(),
        analysis.activity.len(),
        analysis.conversations.len(),
        if analysis.stats.conversations_limited {
            " (limited)"
        } else {
            ""
        }
    )?;
    writeln!(out, r#"<h2 id="findings">Findings</h2>"#)?;
    if analysis.findings.is_empty() {
        writeln!(
            out,
            "<p>No matching patterns. {} Review the activity and conversations below.</p>",
            escape(analysis.coverage_note())
        )?;
    }
    for (i, hit) in analysis.findings.iter().enumerate() {
        let level = if hit.priority() { "priority" } else { "review" };
        let open = if i == 0 { " open" } else { "" };
        let elapsed = (hit.first().time - analysis.stats.start).as_secs_f64();
        writeln!(
            out,
            r#"<details class="{level}"{open}><summary><span class="tag">{level}</span><strong>{}</strong><time>+{elapsed:.3} s</time></summary>
            <article><b>{}</b><dl><dt>Observed</dt><dd>{}</dd><dt>{}</dt><dd>{}</dd><dt>Next check</dt><dd>{}</dd></dl>"#,
            hit.title(),
            escape(&hit.route()),
            escape(&hit.measurement()),
            hit.threshold_label(),
            escape(&hit.threshold()),
            escape(hit.guidance())
        )?;
        writeln!(
            out,
            r#"<div class="scale">0 s<div class="track" role="img" aria-label="Timing from first evidence frame">"#
        )?;
        let span = hit.span().as_secs_f64();
        for a in hit.evidence() {
            let offset = (a.packet.time - hit.first().time).as_secs_f64();
            let x = if span == 0.0 {
                0.0
            } else {
                offset / span * 100.0
            };
            writeln!(
                out,
                r#"<i style="left:{x:.3}%" title="Frame {} at +{offset:.6} s"></i>"#,
                a.packet.frame
            )?;
        }
        writeln!(
            out,
            r#"</div>{span:.3} s</div><div class="scroll events" tabindex="0" role="region" aria-label="Evidence"><table><thead><tr><th>Frame</th><th>Capture +s</th><th>Source</th><th>Destination</th><th>Observed evidence</th></tr></thead><tbody>"#
        )?;
        for a in hit.evidence() {
            let p = a.packet;
            let (src, dst) = p.endpoints();
            writeln!(
                out,
                "<tr><td>{}</td><td>{:.6}</td><td>{src}</td><td>{dst}</td><td>{}</td></tr>",
                p.frame,
                (p.time - analysis.stats.start).as_secs_f64(),
                escape(&analysis.detail(hit, a))
            )?;
        }
        writeln!(
            out,
            r#"</tbody></table></div><span class="note">Wireshark · {}</span><br><code>{}</code></article></details>"#,
            hit.filter_label(),
            hit.filter()
        )?;
    }
    writeln!(out, r#"<h2 id="activity">Application activity</h2>"#)?;
    if analysis.activity.is_empty() {
        writeln!(out, "<p>No supported application messages decoded.</p>")?;
    } else {
        writeln!(
            out,
            r#"<div class="scroll events" tabindex="0" role="region" aria-label="Application activity"><table><thead><tr><th>Frame</th><th>+s</th><th>Protocol</th><th>Source → destination</th><th>Details</th></tr></thead><tbody>"#
        )?;
        for a in &analysis.activity {
            let p = a.packet;
            writeln!(
                out,
                "<tr><td>{}</td><td>{:.3}</td><td>{}</td><td>{} → {}</td><td>{}</td></tr>",
                p.frame,
                (p.time - analysis.stats.start).as_secs_f64(),
                a.message.label(),
                p.src,
                p.dst,
                escape(&a.message.detail())
            )?;
        }
        writeln!(out, "</tbody></table></div>")?;
    }
    writeln!(
        out,
        r#"<h2 id="peers">{}</h2>"#,
        conversation_title(analysis)
    )?;
    if analysis.conversations.is_empty() {
        writeln!(out, "<p>No decoded TCP, UDP or ICMP packets.</p>")?;
    } else {
        writeln!(
            out,
            r#"<div class="scroll" tabindex="0" role="region" aria-label="Conversations by wire bytes"><table><thead><tr><th>Peer A</th><th>Peer B</th><th>Protocol</th><th>Packets</th><th>A → B bytes</th><th>B → A bytes</th></tr></thead><tbody>"#
        )?;
        for c in analysis.conversations.iter().take(TOP_PAIRS) {
            writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                c.a, c.b, c.transport, c.packets, c.from_a, c.from_b
            )?;
        }
        writeln!(out, "</tbody></table></div>")?;
    }
    writeln!(
        out,
        "<footer>Findings are investigation leads. HTTP and TLS parsing requires complete headers in a single TCP segment. No decryption or file execution checks.</footer></main></html>"
    )?;
    out.flush()
}
