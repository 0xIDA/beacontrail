![BeaconTrail — ASCII radar and a timeline of the eight TCP connections in the demo](docs/beacontrail.gif)

# BeaconTrail

[![Build and release](https://github.com/0xIDA/beacontrail/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/0xIDA/beacontrail/actions/workflows/ci.yml)
[Download](https://github.com/0xIDA/beacontrail/releases/latest) · [Field guide](docs/guide.md) · [Detection tests](docs/evaluation.md) · [ML results](docs/ml-evaluation.md)

BeaconTrail is a Rust terminal app for investigating PCAP files offline. Open a capture, pick a finding and jump to the packets behind it. Each finding gives you a Wireshark filter so you can check the evidence yourself.

## Try it

Extract the [release archive](https://github.com/0xIDA/beacontrail/releases/latest) for your machine. Open a terminal in the extracted folder and run the demo. It builds 62 packets in memory and sends no traffic.

| System | Archive | Run |
| --- | --- | --- |
| Windows x64 | [ZIP](https://github.com/0xIDA/beacontrail/releases/latest/download/beacontrail-windows-x86_64.zip) | `.\beacontrail.exe --demo` |
| Linux x64 | [tar.gz](https://github.com/0xIDA/beacontrail/releases/latest/download/beacontrail-linux-x86_64.tar.gz) | `./beacontrail --demo` |
| macOS, Apple silicon | [tar.gz](https://github.com/0xIDA/beacontrail/releases/latest/download/beacontrail-macos-arm64.tar.gz) | `./beacontrail --demo` |
| macOS, Intel | [tar.gz](https://github.com/0xIDA/beacontrail/releases/latest/download/beacontrail-macos-x86_64.tar.gz) | `./beacontrail --demo` |

The binaries are unsigned. Each release includes [SHA-256 checksums](https://github.com/0xIDA/beacontrail/releases/latest/download/SHA256SUMS) for the archives. You can also [build from source](#build-from-source).

## Why did this connection stand out?

In the demo, `192.0.2.10` connects to `198.51.100.7:443` eight times in seven minutes. The gaps are 59, 61, 59, 61, 59, 61 and 60 seconds. The server replies every time. That's enough to flag possible beaconing. A scheduled health check could produce the same pattern.

![Findings view showing the eight starts, their replies and the Wireshark filter](docs/demo.png)

Press **Enter** on the first row to see the SYN in frame 1, the SYN-ACK in frame 2 and the ACK in frame 3. To check the original capture in Wireshark, paste the filter from the bottom of the screen. The next question is which process on the client opened those connections.

<details>
<summary>Packet view · the first handshake</summary>

![Packet preview showing the handshake and wire lengths](docs/packets.png)

</details>

<details>
<summary>HTML report · the same traffic compared with a trained baseline</summary>

Run `./beacontrail --demo --ml --html review.html` and open the file locally. The model picked out the same eight frames. It shows how regular these starts were compared with the five closest examples in its training data.

![Offline report showing the ML comparison, timeline and all eight sample frames](docs/report.png)

</details>

## Investigate your own capture

Use classic PCAP with Ethernet or raw IP. Extract ZIP files first and convert PCAPNG to PCAP. Reports use a new filename each time to protect previous work.

```sh
./beacontrail traffic.pcap
./beacontrail traffic.pcap --summary
./beacontrail traffic.pcap --ml --html review.html
```

**1** opens findings, **2** packets, **3** application activity and **4** conversations. Use **←** and **→** to switch findings and **q** to quit.

Rules run on every capture. They look for patterns such as scanning, bursts of failed DNS lookups, periodic polling and downloads followed by unusual outbound traffic. You can also supply a [local watchlist](docs/guide.md#local-watchlists). The analyzer never uploads the capture. Reports can still contain addresses, domains and filenames.

## Teach it what normal looks like

`--ml` uses a baseline trained on [six public captures](docs/ml-training.tsv). The model compares host, TCP and UDP activity with its five nearest examples. It scores differences in timing, volume, failed connections and other measurements. IP addresses and domain names stay out of the training vectors.

To learn your own network, choose trusted captures from different parts of the day. Keep a later, known-clean capture aside to check how many alerts you get.

```sh
./beacontrail --train office.btmodel workday.pcap overnight.pcap
./beacontrail next-day.pcap --model office.btmodel --summary
./beacontrail incident.pcap --model office.btmodel --html incident.html
```

Analysis leaves the model unchanged. Check the scored window counts in the summary. A short capture can have too little traffic to score.

## What it caught and missed

In six held-out Android malware captures, the model flagged the documented controller connection in **five**. It gave **none** of those six connections an explicit C2 label. It also produced 54 leads across seven benign captures. An anomaly is a reason to inspect the packets.

- [ML evaluation](docs/ml-evaluation.md) covers 43 inputs, the train/test split, false alarms and how to rebuild the model.
- [Rule evaluation](docs/evaluation.md) covers 572 public PCAPs, labeled CTU-13 flows and a [worked investigation](docs/guide.md#example-investigation).
- [Field guide](docs/guide.md#coverage-and-privacy) lists the parser limits, evidence retained and what encrypted traffic can hide.

## Build from source

Use a current stable Rust toolchain.

```sh
git clone https://github.com/0xIDA/beacontrail.git
cd beacontrail
cargo test --locked
cargo build --release --locked
./target/release/beacontrail --demo
```

[GitHub Actions](.github/workflows/ci.yml) runs the tests and demo on all four targets. Pushing a tag matching the package version, such as `v0.2.0`, publishes the archives and checksums after all four builds pass.
