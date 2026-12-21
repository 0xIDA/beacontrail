# Detection evaluation

For the trained baseline, unseen traffic, and a comparison against the same rules with ML disabled, see the [ML evaluation](ml-evaluation.md). This page records the earlier rule evaluation.

All runs used release binaries with the watchlist disabled. The GitHub captures and some CTU-13 examples informed rule development. These measurements document behavior on development data. They cannot establish accuracy on an unfamiliar network.

## Full mirror run

The [GitHub mirror](https://github.com/tatsuiman/malware-traffic-analysis.net) contained 572 distinct PCAP files in [tree a5a261c](https://api.github.com/repos/tatsuiman/malware-traffic-analysis.net/git/trees/a5a261cacaf84079e4c0e0f2729c81226a27eca7). Local sizes and Git blob IDs matched all 572 entries. The [per-file table](mirror-results.tsv) covers 1,853,756 frames. Each row counts findings and the subset whose titles start with “Possible C2”. The original columns come from rerunning the saved pre-expansion binary on the same inputs.

| Measure | Original | Before PE polling | Current |
| --- | ---: | ---: | ---: |
| Captures with any finding | 375 | 570 | 570 |
| Captures with a possible C2 finding | 77 | 181 | 181 |
| Possible C2 findings | 107 | 381 | 382 |
| All findings | 753 | 1,822 | 1,823 |

The mirror has no per-flow C2 labels in this snapshot. An Office document can produce a finding on its own. Multiple captures may cover related activity. Treat these figures as counts of investigation leads. The HTML and text reports agreed, and an independent tcpdump pass checked all 9,830 evidence rows for frame number, endpoints and relative time. The Wireshark filters contained the same frame numbers.

### What changed

- The November 2 Neutrino example (`36507f459104`) now links eight GETs for different filenames to eight responses with PE signatures. The requests at frames 47 through 1996 use eight client ports and average 10.04 seconds apart. This adds evidence to a capture that already had five timing alerts. The other 571 summaries stayed identical.
- Six captures now link a Windows download response to a burst of GET requests and a multipart upload. In the April 7 first run (`31591e8bca4f`), frames 253/255 show the declared download. Between frames 710 and 781, one client makes six GETs with varying query lengths, receives six 12-byte replies, and submits a multipart POST at 762. The destination hostname stays the same across two IPs. The 11.27-second sequence could also be installer telemetry. The MIME type leaves the downloaded contents unverified.
- In the November 16 example (`1cff1af22f1a`), the response starting at frame 721 finishes at 724. Counting the complete response gives six 177-byte POSTs and six 23-byte replies, averaging 70.51 seconds between requests. This replaces a request-only lead.
- Two files had no findings. The September 1 popup example (`3db42ede73f1`) has a large TLS conversation and an empty HTTP page. The December 11 fake NF-e example (`aa9d2b2d3548`) includes encrypted transfers and a GET to a numeric host with an empty response. Neither offers enough visible evidence for these rules. A quiet result does not establish safety.

### Checks against memorizing examples

1. In memory, apply a one-to-one substitution to IPv4 address octets, preserving decimal widths. Apply the same substitution to numeric HTTP Host and Location targets. Pass the modified captures through standard input. All 382 possible C2 findings kept the same titles and evidence frames. This checks address dependence. Other payloads and DNS names remained in place. The reader skips checksum verification.
2. In the six new upload cases, separately rename HTTP hostnames while preserving equality and length. All six links survive. Remove the upload request from each original capture and the link disappears in all six, while the declared download remains.
3. Isolate the eight SYN and SYN-ACK pairs listed below from scenario 6. Their original timing triggers a beacon. Shift the last four pairs by 120 seconds and it disappears with identical packet bytes. The full capture contains other qualifying windows, so changing a single gap in that longer trace can move the finding.
4. In both scenario 8 and Neutrino, rename all eight requested files while keeping their names distinct. The PE polling alert keeps the same evidence. In the isolated eight exchanges, making the basenames identical or delaying the last four exchanges by 120 seconds removes that alert. The synthetic tests also reject missing signatures, unsuccessful responses and mixed services.

## Public malspam captures

The four files came from the [tatsuiman mirror of Malware Traffic Analysis](https://github.com/tatsuiman/malware-traffic-analysis.net). The Git blob identifiers below were checked against the mirror using `git hash-object` on each local PCAP. The app reads packet bytes and has no access to the capture name during classification.

| Capture and Git blob prefix | Frames | Application events | Findings and evidence |
| --- | ---: | ---: | --- |
| 2016-12-13 DomainCop · `e861ce42` | 2,026 | 8 | Five findings. Script attachment at 11/13, PE at 26/28, UDP bursts, and two linked sequences. |
| 2016-12-15 CCNotice · `5b448cee` | 1,517 | 6 | Four findings. Document at 4/6, PE at 119/121, UDP bursts and a PE-to-UDP link. The document and PE were over 120 seconds apart. |
| 2016-12-16 Locky example · `e6d5dc2e` | 353 | 22 | Two findings. Repeated POSTs to numeric hosts at 268, 277 and 283. Later HTTP 200 replies at 293, 299 and 305 grow from 361 to 1,059 to 9,811 declared bytes. |
| 2017-01-30 UPS part 1 · `72d20cb2` | 224 | 2 | One finding. A Word document response at frame 6 following the request at frame 4. Only one TCP start was present. |

In DomainCop, the first script request and the PE response were 15.705 seconds apart. UDP traffic from the same client started 3.61 seconds after that response. An independent `tcpdump -nn -tt -r` pass confirmed the frame positions, 1,728 UDP datagrams to port 6892 and 576 distinct destination IPs. Frames 284–859, 860–1435 and 1440–2015 cover the three bursts.

These examples show why a TCP-only checker could return no matches. Each capture contains at most four TCP starts. The sample names are dataset labels. BeaconTrail makes no malware-family attribution. The findings can overlap and do not imply file execution or confirmed command and control.

## Controls and labeled traffic

| Input | Observations | Result |
| --- | --- | --- |
| Built-in synthetic demo | 62 records, eight regular TCP starts with replies, 20 other distinct ports and 18 UDP packets | Both planted patterns matched. The SYN frame numbers were independently checked with tcpdump. |
| Synthetic health check | 12 TCP starts to the same service at 30-second intervals, each with a SYN-ACK | One benign group was flagged. Timing alone cannot distinguish this case from suspicious polling. |
| pcap-parser 0.17.0 NTP fixture | 12 UDP records, five IPs | Zero matches. The peer view listed six conversations. |
| Protocol controls | 16 small files covering DNS, DHCP, FTP, HTTP, mail, NTP and other protocols | No findings. This set is too small to estimate a false-positive rate. |
| CTU-13 scenario 6 | 24,764 records with 24,240 TCP, 147 UDP and 377 unsupported records | One periodic group matching the single labeled TCP C2 group and a separate burst of attempts to many mail servers. |
| [CTU-13 scenario 9 normal capture](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-50/) | 20,549 records in `normal-capture-20110817.pcap`. Eight TCP starts averaged 8.10 seconds apart. | The initial timing alert became a review of periodic Remote Desktop connections. No C2 findings remained. |

### Comparison with independent flow labels

Using six [CTU-13 scenarios](https://www.stratosphereips.org/datasets-ctu13/), count a TCP group once per scenario, client IP, destination IP and destination port. Take the reference from outbound botnet flow labels containing `-CC`. Check the source and destination sockets of evidence frames against tcpdump, orient each socket pair using the first SYN, and require a unique outbound reference row and an adjusted start time within one second. Estimate the clock offset separately per scenario from the median difference for unambiguous outbound TCP rows without a C2 label.

| Scenario | Labeled groups | Original matches | Current matches | Missed | Additional groups flagged |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 22 | 1 | 13 | 9 | 11 |
| 2 | 24 | 3 | 17 | 7 | 5 |
| 5 | 7 | 0 | 6 | 1 | 1 |
| 6 | 1 | 1 | 1 | 0 | 0 |
| 7 | 2 | 0 | 0 | 2 | 0 |
| 8 | 3 | 2 | 3 | 0 | 0 |
| **Total** | **59** | **7** | **40** | **19** | **17** |

The additional groups lack a matching C2 label. They include periodic traffic labeled as advertising and should be reviewed as potential false positives. These botnet-only PCAPs do not measure normal enterprise traffic. Matching any qualifying evidence socket credits a group once, even if most of its flows go unreported. Ambiguous sockets or clock drift can also cause misses.

One recovered group in scenario 1 had HTTP 200 headers at frame 557, two body bytes at 558 and a FIN at 559. Similar exchanges on separate connections now support the hex-field check. Scenario 2 includes a related sequence where the short replies change length. Scenario 7 still misses both labeled groups, including irregular GETs with empty 404 replies. A failed request alone carries too little evidence to classify as C2.

### First run on two additional captures

Before changing the rules, BeaconTrail matched two of the three TCP C2 groups in [scenario 8](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-49/). The missed [labeled flow](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-49/detailed-bidirectional-flow-labels/) carried multiple executable downloads over one TCP connection. The earlier rule grouped GETs by filename, so it showed the transfers separately. Grouping verified PE responses by client and directly addressed service revealed eight distinct requests 12.34 seconds apart on average, with 1.7% variation. Frames 219–518 show the first qualifying window. This example informed the rule, so the updated three of three is a development result.

The normal capture and scenario 8 both had regular connections to TCP/3389. The normal sample had a visible [Remote Desktop request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/18a27ef9-6f9a-4501-b000-94b1fe3c2c10) with an RDP cookie and a [server confirmation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/13757f8f-66db-4273-9d2c-385c33b1e483) on each of the eight sockets. The updated analyzer keeps the connection evidence and recommends checking access logs. It discards the cookie value. Scenario 8 used HTTP on the same port and retained its beacon alert. Missing, split or unrecognized handshakes can still leave a generic timing alert.

## CTU-13 case study

The input was the 5,284,095-byte botnet-only PCAP from [CTU-13 scenario 6](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-47/). The reference was the [bidirectional flow label file](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-47/detailed-bidirectional-flow-labels/). Only the PCAP and the text flow labels were used. Neither is distributed here.

- **Capture** — `botnet-capture-20110816-donbot.pcap`, SHA-256 `28b49ca3e483a37c445474451b0cbe71cfa5a366cab67371031782b7a628d580`.
- **Reference** — `capture20110816.binetflow`. The 199 rows labeled `flow=From-Botnet-V47-TCP-CC73-Not-Encrypted` shared a single source IP, destination IP and destination port.
- **Analysis** — 1,558 distinct decoded IPs, 4,531 deduplicated TCP attempts and 235 matching replies. The first qualifying window had a 35.12-second mean gap and 13.9% CV. The evidence frames were 9447, 9531, 9590, 9672, 9753, 9818, 9910 and 10062.
- **Group comparison** — One labeled group matched, zero labeled groups missed and zero unmatched finding groups. The rule emits the first qualifying window per service. It did not classify 199 individual flows. Other botnet behavior was outside this comparison.
- **Runtime** — About 29 ms median on this Apple Silicon Mac with Rust 1.100.1. Measured 20 release CLI runs after one warm-up with output discarded, including process startup. This timing applies to one small cached file.

### Checking the timestamps

1. Run the release binary on the capture with `--summary`. Decode the original file independently with `tcpdump -nn -tt -r` and keep its original frame numbering.
2. Interpret the label timestamps as UTC+02:00. Pair initial SYNs with labeled TCP rows using both IPs and both ports. For calibration, keep only tuples with one reference row and use the first observed SYN for each tuple. Exclude the eight evidence frames.
3. For the 183 other pairs the median label start time minus packet time was +3.990636 seconds. The observed range was +3.967394 to +4.015313 seconds. Using a single uncorrected clock would give a misleading mismatch.
4. All eight evidence tuples matched uniquely. Their raw offsets ranged from +3.979307 to +3.980692 seconds. The largest residual after applying the independent median was 11.33 ms.

There is no representative benign network baseline here. The synthetic health check demonstrates one false positive. Broader precision and recall remain unmeasured. The Wireshark expressions were cross-checked by frame number with tcpdump, without running Wireshark.

Dataset attribution — S. García, M. Grill, J. Stiborek and A. Zunino, [An empirical comparison of botnet detection methods](https://doi.org/10.1016/j.cose.2014.05.011), Computers & Security, 2014. [CTU-13 dataset description](https://www.stratosphereips.org/datasets-ctu13/).
