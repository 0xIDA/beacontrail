# BeaconTrail

BeaconTrail is an offline Rust analyzer for classic Ethernet and raw IP PCAP files. It connects suspicious activity to the frames that explain it. Use the terminal to investigate a host, then export a self-contained HTML report with evidence, timing and Wireshark filters.

Rules and protocol signatures run on every capture. Add `--ml` to compare traffic against a bundled model trained on six public normal captures. You can also train a baseline for your own network. Read the [ML evaluation](docs/ml-evaluation.md) for held-out captures, misses and false alarms, or the [rule evaluation](docs/evaluation.md) for the original 572-capture audit.

![BeaconTrail showing eight regularly spaced SYNs and their reply frames](docs/demo.png)

## Run it

Build with a current stable Rust toolchain, then run the binary in a terminal. No capture privileges or network connection are required to analyze a file.

```sh
cargo build --release --locked
./target/release/beacontrail --demo
./target/release/beacontrail "lab capture.pcap"
./target/release/beacontrail "lab capture.pcap" --summary
./target/release/beacontrail "lab capture.pcap" --html report.html
./target/release/beacontrail "lab capture.pcap" --ml --html ml-review.html
./target/release/beacontrail --demo --watchlist docs/demo-watchlist.txt
```

Use a new filename for each report. The app refuses to overwrite existing files. Redirecting output or using `--html` also prints the text summary. Exit codes are 0 for completed analysis, 1 for file or processing errors and 2 for incorrect arguments.

The demo creates 62 frames in memory and sends no traffic. To save a copy for Wireshark, run `cargo test --test cli make_demo -- --ignored` once in a fresh checkout. It writes `target/demo.pcap` if that path is free.

## Learn normal traffic

Use trusted captures covering the normal workday, idle periods, backups and updates. Set aside a later clean capture to see how much noise the model generates. Keep suspected incidents out of training.

```sh
./target/release/beacontrail --train office.btmodel normal-day.pcap normal-night.pcap
./target/release/beacontrail next-day.pcap --model office.btmodel --summary
./target/release/beacontrail incident.pcap --model office.btmodel --html incident.html
```

Training stores numeric examples on this machine. It omits IP addresses, hostnames, exact port numbers, paths and raw payloads. The activity counts can still be sensitive. Analysis never updates the baseline. To refresh it, train a new file on reviewed captures. Retrain older model formats with this build.

An **ML** finding shows the feature that contributed most to the distance, its observed value, the average of the five nearest normal examples and the learned cutoff. Follow the Wireshark filter to inspect the sampled frames. The model can flag unfamiliar peers through unusual behavior, including failed DNS queries, scans, transfers, high rates, fragmentation and repeated exchanges. Behavior names are analyst guidance. A high score alone cannot establish a compromise.

The terminal, HTML and text output distinguish ML leads from rules. Use `--summary` to check how many host, TCP and UDP windows were scored. A profile needs 20 training windows. Short or sparse captures can have zero eligible windows. A quiet report cannot certify that traffic is safe.

## Investigate a capture

Use at least 80 columns and 24 rows. A 104 × 31 terminal fits all eight demo beacon frames.

| Key | Action |
| --- | --- |
| 1 | Findings, with linked sequences and watchlist matches first |
| 2 | [Packet preview](docs/packets.png) with addresses, ports, flags and wire length |
| 3 | Application activity with HTTP metadata, DNS results, TLS server names and IRC registration |
| 4 | Peer conversations ranked by wire bytes, with both directions and a Wireshark filter |
| Tab / Shift+Tab | Next or previous view |
| ← / → | Previous or next finding |
| ↑ / ↓ or k / j | Select a row and highlight its time |
| Enter | Inspect the selected finding's application event or preview packet when available. Press 1 to return |
| Home / End or Page Up / Page Down | Jump to an edge or move ten rows |
| q or Esc | Exit |

When there are no findings, the first screen still shows the largest conversations. Each conversation combines all ports between two IPs for one transport. Peer A and B are sorted by address. A does not imply the initiator. Wire bytes include headers and retransmissions. The text and HTML reports list the ten largest conversations. The text summary previews 30 application events while HTML includes all decoded events.

### Example investigation

In the [DomainCop exercise](docs/evaluation.md#public-malspam-captures), only four TCP attempts were visible. The most useful evidence was in the application traffic. Frames 11 and 13 show a script attachment. Frames 26 and 28 show a second HTTP exchange with a Windows PE signature. The same client sent UDP packets to 576 IPs shortly afterward.

To check the sequence, use this display filter in Wireshark. The last two frames mark the edges of the first UDP burst.

```text
frame.number in {11, 13, 26, 28, 284, 859}
```

Check the endpoint's file creation, process and network logs before attributing the UDP activity to the download. A PE signature identifies a file format. It cannot establish execution or intent.

## Rules and interpretation

These are selected examples. Each finding includes the observed measurements, the rule and a suggested check. “Possible C2” means the evidence warrants review for command and control. A recurring health check can produce exactly the same timing as a beacon.

| Pattern | Trigger | Check before escalating |
| --- | --- | --- |
| Possible C2 beaconing | Eight TCP starts with matching SYN-ACKs from one service, mean gap ≥ 5 s and coefficient of variation ≤ 15% | Health checks and scheduled updates |
| Periodic Remote Desktop connections | All eight timed starts have an RDP cookie in a connection request and a matching server confirmation within two seconds of each SYN. This replaces the generic beacon alert. | Authorized access, reconnects and failed logins. The handshake cannot establish login success. |
| Possible port scan | 20 distinct destination ports on one host from one source in 10 s | Authorized inventory scans |
| Periodic HTTP requests | Eight requests from one client to the same service, method, host and basename using the same timing test | Polling APIs and monitoring agents |
| Possible C2 polling for Windows executables | One client requests eight distinct basenames at regular intervals from the same directly addressed IP service. Each GET receives HTTP 200 and a Windows PE signature before the next request. | Software distribution, scheduled updates and the process requesting the files |
| Check-ins and upload after a download | Within 120 s of a PE or a response labeled as a Windows download, one client makes six GETs and a multipart POST to another service. GET query lengths vary, short replies match in size, and the same hostname spans multiple IPs. | Installer telemetry and the owning process |
| Check-ins with hex fields | Five separate exchanges over 30 s to one hour with equal short reply lengths and varying hexadecimal field lengths or five directly addressed servers | Analytics and telemetry |
| Encrypted polling | Repeated TLS connections or records with corroborating timing, length, or download evidence | Scheduled jobs and VPN clients |
| Binary protocol signatures | Examples include two correctly framed messages with a known marker and a mining login paired with a job response | Protocol identity and authorized tools |
| Repeated POSTs to numeric hosts | Three POSTs with a numeric Host header from one client to the same basename within 300 s | Internal APIs and appliances |
| HTTP file transfer | A paired request and eligible 2xx response with an Office filename or MIME type, script attachment, executable filename or PE signature | Legitimate documents, installers and software distribution |
| Failed DNS lookups | 12 different NXDOMAIN names for one client in 60 s | Resolver outages and misconfiguration |
| UDP burst | One source reaches at least 64 distinct destination IPs on one UDP port in 5 s | Discovery and peer-to-peer software |
| Document or script followed by PE | The same client receives a script attachment or document response, then a PE response within 120 s | Process tree and download history |
| PE followed by UDP burst | The same client starts a qualifying peak UDP window within 120 s of a PE response | Process responsible for outbound traffic |

Priority highlights linked activity, selected signatures or a local watchlist match. An underlying transfer and its linked sequence can both appear. Finding counts do not measure the number of infections.

- Timing uses capture timestamps. The coefficient of variation is the population standard deviation of seven gaps divided by their mean. TCP groups share source IP, destination IP and destination port. Identical SYN endpoints and initial sequence numbers within 60 seconds count once. A reverse SYN-ACK must acknowledge that sequence plus one within ten seconds. A complete handshake requires further evidence.
- The HTTP checker pairs requests with responses in order by socket pair, expires requests after 120 seconds and deduplicates TCP sequence numbers per direction. File checks skip HEAD responses, 204, 205 and zero declared length. A PE match requires both the MZ prefix and the PE signature at the offset given in the header. A MIME type alone leaves the file contents unverified.
- UDP bursts are separated by gaps over five seconds. The checker counts all datagrams in qualifying bursts and reports the largest five-second destination count. Evidence samples show peak window edges for up to eight bursts per source and destination port.

### Local watchlists

Pass `--watchlist path/to/indicators.txt` with one exact IP address or ASCII domain per line. Blank lines and lines beginning with `#` are ignored. The limit is 1 MiB. Use the [demo list](docs/demo-watchlist.txt) to check a synthetic DNS name and IP.

The app compares both endpoints on decoded TCP/UDP packets and checks domain names in DNS questions, HTTP Host headers and TLS ClientHello SNI. Names are case-insensitive and can end in a dot. Subdomains need their own entries. Each match includes the earliest frame and the total matching frame count. DNS queries and replies can both count. A lookup alone cannot show that a connection succeeded. No feed is bundled or contacted.

## Coverage and privacy

- Classic PCAP 2.4 with Ethernet or raw IP, IPv4 or IPv6 and TCP, UDP or ICMP. Select the extracted PCAP for ZIP archives. Export PCAPNG to classic PCAP first.
- Frames retain their original numbering. Malformed frames, fragments and unsupported protocols count toward skipped transport records. ML uses IP fragment counts and timing in host windows only. A broken record boundary stops analysis. The app does not verify checksums, decrypt traffic, reassemble full streams, extract files or execute payloads.
- HTTP/1 headers and TLS ClientHello records must fit in one TCP segment. Some body checks follow contiguous segments, including PE signature offsets and short HTML responses. Short unencoded replies can count up to 64 bytes over two seconds, using Content-Length or an explicit connection close and server FIN. Timing uses the response header frame. Gaps, missing packets, socket reuse and split messages can affect correlation. DNS decoding covers single-question UDP/53 messages up to 4 KiB. DNS results show up to four IP addresses.
- The preview retains 10,000 decoded packets. The peer view tracks the first 100,000 distinct IP-pair and transport combinations and indicates when limited. Detection continues beyond both previews. TCP exchange checks retain the first 500,000 eligible payload segments and display a warning when limited. Hard limits per capture include a 1 MiB reader buffer, 100,000 IPs, 500,000 SYN/SYN-ACK events, 500,000 UDP records including DNS, 100,000 TCP application events and 1,000,000 ML packet observations before adding deduplicated starts. Exceeding a hard limit returns an error.
- Captures are read-only. Reports omit the capture path, request bodies, cookies, query strings and raw packet bytes. Sanitized domains, filenames, final URL path components and endpoint addresses can still be sensitive. Review reports before sharing. HTML is script-free and works offline.

## Code and checks

The Rust library decodes packets in `capture.rs`, extracts application metadata in `activity.rs`, learns and scores traffic in `model.rs` and evaluates rules in `detect.rs`, `intelligence.rs`, `streams.rs` and `watchlist.rs`. The terminal and both report formats share the same analysis and explanations. See the [mirror results with ML](docs/ml-mirror.tsv) and the [earlier rule counts](docs/mirror-results.tsv).

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```
