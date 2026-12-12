# Rust-CICFlow

[![Rust](https://img.shields.io/badge/rust-1.98-orange.svg)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](experiment-results/implementation/unsafe_audit.md)
[![Speed-up vs Java](https://img.shields.io/badge/speed--up_vs_Java-7.5x--8.7x-blue.svg)](experiment-results/README.md#rq1-throughput)

A fast, memory-safe reimplementation of [CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter) in
Rust. It computes the same 84 bidirectional flow features as the extractor behind the CIC-IDS2017,
CSE-CIC-IDS2018 and CIC-DDoS2019 datasets, from PCAP/PCAPNG files or a live interface, and writes
CSV or JSON with the CIC column schema.

<p align="center">
  <img src="assets/throughput_comparison.svg" alt="End-to-end throughput per engine and workload" width="780"/>
</p>

## Features

- **CIC-compatible output**: the 84 CICFlowMeter features with the same CSV header.
- **Fast**: 250k–340k packets/s on one core for full CIC-IDS2017 days, 7.5–8.7× faster than Java
  CICFlowMeter; directories of captures run in parallel.
- **Bounded memory**: streaming per-flow statistics, no packet buffering; `--max-flows` caps the flow
  table under SYN floods and scans.
- **Correct flows**: one record per TCP connection (FIN from both sides, RST or timeout), no
  `Infinity`/`NaN` rates, no negative durations. `--compat` reproduces the legacy Java v4.0 behaviour.
- **Robust input handling**: malformed captures are rejected without crashes or unbounded allocations
  (0 crashes on 480 corrupted captures, 0 fuzzing findings).
- **Memory safe**: `#![forbid(unsafe_code)]`.

```mermaid
flowchart LR
    A["PCAP / PCAPNG<br/>or interface"] --> B["reader +<br/>decoder"]
    B --> C["flow table<br/>(5-tuple)"]
    C --> D["streaming<br/>accumulators"]
    D --> E{"teardown"}
    E -->|closed| F["CSV / JSON<br/>writer"]
    E -->|open| C
```

## Installation

```bash
git clone https://github.com/dr-skaragiannis/Rust-CICFlow.git
cd Rust-CICFlow
cargo build --release --no-default-features   # offline captures only
cargo build --release                         # + live capture (needs libpcap / Npcap SDK)
```

## Usage

```bash
# One capture -> CSV in ./output
target/release/cicflowmeter -r capture.pcap -o output

# Legacy Java CICFlowMeter v4.0 behaviour (first-FIN teardown)
target/release/cicflowmeter -r capture.pcap -o output --compat

# A directory of captures, 8 threads, labelled JSON Lines
target/release/cicflowmeter -r captures/ -o output --format jsonl --threads 8 --label benign

# Bound the flow table (sensor use)
target/release/cicflowmeter -r capture.pcap -o output --max-flows 500000
```

Run `cicflowmeter --help` for all options. Tests: `cargo test --release --no-default-features`.

## Results

Measured on one laptop (AMD Ryzen 7 6800HS, 40 GB RAM, Windows 11), every engine single-threaded.

| | Java CICFlowMeter | Python cicflowmeter | NFStream | Rust-CICFlow |
|---|---|---|---|---|
| Throughput, full CIC-IDS2017 days (pkt/s) | 29k–45k | did not finish | 79k–158k | **252k–336k** |
| Peak memory, full days | 1.3–1.6 GiB | > 4 GiB | 0.4–1.0 GiB | 0.6 GiB |
| 480 corrupted captures: crashes / invalid output | 0 / 53 | 14 / 23 | 0 / 0 | **0 / 0** |
| 3 M-flow SYN flood, peak memory | out of memory | > 5 GiB | 13.7 GiB | 7.6 GiB, **1.6 GiB** with `--max-flows` |

<p align="center">
  <img src="assets/state_exhaustion_memory.svg" alt="Peak memory under SYN floods, port scan and elephant flows" width="780"/>
</p>

Full tables and figures: [`experiment-results/README.md`](experiment-results/README.md#results).
To reproduce the experiments, see [`evaluation/README.md`](evaluation/README.md).

## Repository layout

| Path | Content |
|---|---|
| `src/` | the engine and the `cicflowmeter` CLI |
| `tests/`, `benches/`, `examples/` | integration tests, benchmarks, API examples and the fuzzing harness |
| `evaluation/` | the evaluation harness and [reproduction guide](evaluation/README.md) |
| `experiment-results/` | the measured data and [results](experiment-results/README.md) |
| `assets/` | figures |

## License

MIT (see [LICENSE](LICENSE)).
