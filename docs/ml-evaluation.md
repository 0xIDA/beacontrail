# Learning normal traffic in BeaconTrail

The bundled model learned from **six normal captures**. I tested it on **43 separate PCAP inputs** covering 3,745,629 frames. On six Android remote access trojan captures it highlighted the documented controller connection in five. It gave none of those six connections an explicit C2 label. The distinction matters when reviewing a suspected incident.

## What the model learns

BeaconTrail uses five-nearest-neighbor novelty detection implemented in Rust. Training retains numeric examples and estimates how much their features vary. At analysis time the model looks for behavior far from the nearest normal examples. It has no malware labels, built-in IP list or filename inputs. It never fits on the file being investigated.

| Profile | Groups | Examples retained | Examples of measurements |
| --- | --- | ---: | --- |
| Host | Source IP over 5 minutes | 1,024 | Distinct peers and ports, unanswered starts, DNS errors, ICMP, fragments, IRC, peak rate |
| TCP | Source IP to a destination socket over 30 minutes | 1,024 | Start cadence, payload sizes, paired exchanges, initiator bytes, TLS and HTTP activity |
| UDP | Source IP to a destination socket over 2 hours | 379 | Payload volume, peak rate, source-port diversity and timing of sends and replies |

Each row has 18 numeric features. The IPs and ports group packets and supply evidence. Their identities are absent from the learned vectors. The host and TCP buckets align with timestamp boundaries. UDP buckets start at the first observation. Host and TCP groups need five observations, UDP groups four. The model counts deduplicated TCP starts, TCP payloads, UDP, ICMP and fragment metadata. Fragment counts are host-only. TCP upload counts require a matched SYN and SYN-ACK and can include retransmissions.

Profiles with fewer than 20 training windows are disabled. Above 1,024 rows per profile the trainer samples evenly by position. Training file order therefore matters. Counts use `ln(1+x)`. Timing percentages are divided by ten. Each feature uses its training standard deviation with a minimum scale of 0.5. The score is the root mean square of the five nearest standardized Euclidean distances. The cutoff is the empirical 99th percentile of training scores with each row excluded from its own neighbor search, with a floor of 1.0. This does not guarantee a 1% false alarm rate elsewhere.

The largest contributor to distance determines the displayed feature. Human-written logic interprets it. For example, a possible C2 lead needs an outlying window, strong timing regularity and repeated two-way traffic. The score is a distance, never a probability of compromise. The app keeps the strongest lead per source, service and title, preserves different behaviors and displays up to 25 ML leads. Each links up to eight sample frames. An exchange can generate findings in both directions.

## Test design

I froze the model and scoring logic before the holdout run. During the later run two DNS-heavy files exceeded the old application limit. I changed ingestion so decoded DNS counts against the UDP budget and TCP messages keep their own budget. I reran the suite and verified the same model bytes and identical summaries on the earlier cases. Both large files now run in full.

The [input manifest](ml-holdout.tsv) contains the source URLs, exact input hashes, capture extents and findings. The [training manifest](ml-training.tsv) gives the six model inputs in order. SHA-256 and leading 4 KiB comparisons separated the test files from training and development. The watchlist was off. The same device, sites and malware families can recur across captures. This is a file-level split.

| Set | Inputs | Frames | ML leads shown | ML possible C2 leads | Rule leads |
| --- | ---: | ---: | ---: | ---: | ---: |
| Primary holdout | 20 | 1,196,333 | 216 | 0 | 51 |
| Additional CTU captures obtained after freezing the model | 13 | 2,165,110 | 144 | 5 | 85 |
| Supplementary lab captures kept separate from the blind result | 10 | 384,186 | 47 | 3 | 24 |
| Total | 43 | 3,745,629 | 407 | 8 | 160 |

The 20 primary inputs include six Android experiments, seven normal controls, two CTU-13 traffic samples, two manual attack samples and three other malware lab captures. The web controls and one CTU-13 file cover the first 50,000 frames. The web inputs were converted from PCAPNG to nanosecond classic PCAP. Capture 172 ended with ten bytes of an incomplete record, which were excluded. The 43 inputs produced 144,915 scored windows and 9,989 outliers before grouping. Multiple windows or reports can refer to one event.

I compared ML-enabled and rules-only summaries and checked the HTML filters. A separate packet reader verified the frame number, direction, endpoints and elapsed time of all 2,858 displayed ML evidence rows against the 43 inputs. These checks establish traceability. They cannot determine whether a lead is malicious.

## Evidence and misses

For [Android Mischief v2](https://www.stratosphereips.org/android-mischief-dataset), I required a service-level ML finding with a sampled packet between the documented victim and controller at or after the first infection frame in each scenario README. A host-wide anomaly or a different periodic connection did not count. Captures 01 and 02 were used during development and are excluded here.

| Experiment | First infection frame | Example matching frame | What ML highlighted |
| --- | ---: | ---: | --- |
| 03 HawkShaw | 67,342 | 67,670 | Burst to the controller |
| 04 SpyMAX | 36,901 | 39,884 | 41,353,509 initiator payload bytes in one TCP window |
| 05 AndroRAT | 29,447 | 29,779 | 2,816,503 initiator payload bytes |
| 06 Saefko | 36,728 | — | Missed the service pair. Frame 39,460 appeared only in a host-wide burst |
| 07 AhMyth | 43,577 | 45,276 | TCP retries |
| 08 CLI AndroRAT | 1,431 | 2,260 | Unusual connection activity |

Across these six files the rules produced 24 possible C2 leads. None satisfied the same direct controller-pair check. Some experiments can involve intermediaries. Endpoint overlap alone cannot establish the action performed or identify data theft.

- In [CTU-13 scenario 4](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-45/), ML highlighted 34,391 fragments in one host window and 24,092 ICMP packets in another capture. The sampled frames point from the documented bot to the flood target. The IRC finding at frames 19, 253 and 256 matched the socket pair labeled as IRC C2. The finding described IRC activity without attributing intent.
- In [CTU capture 160](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-160-1/), the authors describe domain generation. ML highlighted 2,135 NXDOMAIN replies in five minutes against a nearest-normal average of 0.4. Frames 6,609 through 11,393 sample the failures. The rule engine also flagged failed lookups. The detector cannot identify the domain generator from that count.
- Both [manual attack 1](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Manual-Capture-Attack-1/) and [manual attack 2](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Manual-Capture-Attack-2/) produced TLS and connection anomalies. Neither identified Heartbleed. Periodic traffic also triggered a rule-based beacon lead.
- The eight explicit ML C2 leads were in captures 130, 132, 133, 168 and 169. The available references do not certify those eight findings. For example, [capture 169](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-169-1/) describes non-TLS activity on TCP/443. The ML check-in lead used TCP/80. I did not count it as a verified match. Captures 129, 143, 175 and 182 had no ML leads or rule findings.

## Normal traffic and personalization

The bundled model showed 54 ML leads across **all seven benign files**, with 454 outliers in 4,580 scored windows. None received an ML C2 label. Two rule-based TLS heartbeats on the smart lock were false C2 alarms. These controls cover two browsing sessions and five captures of the same [Somfy door lock](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-Honeypot-Capture-7-2/). They provide limited evidence about other networks.

I then trained a **separate** model on the original six normal inputs plus the first lock capture, 7-2. The remaining four captures start after that capture ended. I rescored exactly the same later windows with both models. This follow-up uses the previously inspected controls and is separate from the original holdout result.

| Later capture | Windows scored | Bundled outliers | Bundled ML leads | Local outliers and ML leads |
| --- | ---: | ---: | ---: | ---: |
| 7-3 | 360 | 38 | 4 | 0 |
| 7-4 | 698 | 71 | 2 | 0 |
| 7-5 | 701 | 121 | 5 | 0 |
| 7-6 | 702 | 119 | 6 | 0 |
| Total | 2,461 | 349 | 17 | 0 |

All three profiles stayed enabled. The two rule-based false alarms remained. The local model still highlighted the two Android uploads and the CTU-13 flood examples. There was no infected capture of this same lock to measure sensitivity after personalization.

## Development and regression checks

The [68 development files](ml-development.tsv) informed engineering decisions and are excluded from the holdout totals. I checked selected [IoT-23](https://www.stratosphereips.org/datasets-iot23) examples against Zeek flow labels by matching IPv4 socket pairs, transport and the packet timestamp within the labeled interval with two microseconds of tolerance. Unmatched rows remained unknown.

- In the first 50,000 frames of IoT-23 capture 44, both ML check-in leads matched C2-labeled traffic on one connection. All eight sampled packets in each direction matched. The rules had no explicit C2 finding. The binary HTTP and traffic burst samples matched the file download and DDoS labels respectively.
- In capture 39, all eight scan samples matched the horizontal scan label. The service-level IRC samples matched labeled C2, while the DNS burst samples matched benign traffic. Capture 17 had a scan lead and missed the labeled heartbeat and DDoS as separate behaviors.

I also reran the [572-file GitHub mirror](https://github.com/tatsuiman/malware-traffic-analysis.net) as a regression suite. File sizes and Git blob IDs matched. Enabling ML preserved all 1,823 rule findings. ML showed 1,096 additional leads across 389 captures, including 65 possible C2 leads in 54 files. One file had no eligible windows. The [per-file results](ml-mirror.tsv) count leads. The mirror has no independent per-flow verdicts for measuring C2 accuracy.

## Reproduce the model

Build with `cargo build --release --locked`. Use the names, byte lengths, hashes and order in the training manifest. The Echo input uses the first 381,382,500 bytes ending at the last complete record. The PCAPs are excluded from the project. The model format is `beacontrail-knn-v9`.

```sh
./target/release/beacontrail --train rebuilt.btmodel dns4.pcap normal20.pcap normal26.pcap iot-normal5-prefix.pcap normal28.pcap normal18.pcap
cmp rebuilt.btmodel models/ctu-normal.btmodel
./target/release/beacontrail suspect.pcap --ml --summary
./target/release/beacontrail suspect.pcap --summary
```

The rebuilt model matched the bundled file byte for byte. Its SHA-256 is `6b1f0d7747c8a9447809d3904d8930a6c9c32d8ea3d7b375d0abbb68122584d5`.

Traffic sources include the [Stratosphere Laboratory normal captures](https://www.stratosphereips.org/datasets-normal) and [Malware Capture Facility Project](https://www.stratosphereips.org/datasets-malware) at CTU, Kamila Babayeva and colleagues’ Android Mischief dataset, Agustin Parmisano, Sebastian Garcia and Maria Jose Erquiaga’s IoT-23, and [CTU-13](https://www.stratosphereips.org/datasets-ctu13/) by S. García, M. Grill, J. Stiborek and A. Zunino.
