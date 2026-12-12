# Rust-CICFlow

[![Rust](https://img.shields.io/badge/rust-1.98-orange.svg)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](experiment-results/implementation/unsafe_audit.md)

A memory-safe reimplementation of [CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter) in
Rust. It computes the same 84 bidirectional flow features as the extractor behind the CIC-IDS2017,
CSE-CIC-IDS2018 and CIC-DDoS2019 datasets, from PCAP/PCAPNG files or a live interface, and writes
CSV or JSON with the CIC column schema.

## Features

- **CIC-compatible output**: the 84 CICFlowMeter features with the same CSV header.
- **Parallel batch processing**: directories of captures are processed in parallel, one file per thread.
- **Bounded memory**: streaming per-flow statistics, no packet buffering; `--max-flows` caps the flow
  table under SYN floods and scans.
- **Correct flows**: one record per TCP connection (FIN from both sides, RST or timeout), no
  `Infinity`/`NaN` rates, no negative durations. `--compat` reproduces the legacy Java v4.0 behaviour.
- **Robust input handling**: capture headers, record lengths and timestamps are validated before any
  allocation; a malformed record ends the input and the open flows are still exported.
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

Each input capture produces `<capture file name>_Flow.csv` (or `_Flow.json`/`_Flow.jsonl`) in the output directory, one
row per flow in the CIC column order.

| Option | Meaning | Default |
|---|---|---|
| `-r, --read <path>` | capture file or directory of captures | |
| `-i, --interface <name>` | live capture (build with default features) | |
| `-o, --out-dir <dir>` | output directory | `./output` |
| `--format csv\|json\|jsonl` | output format | `csv` |
| `-t, --threads <n>` | files processed in parallel | all cores |
| `-f, --flow-timeout <µs>` | flow timeout | 120,000,000 |
| `-a, --activity-timeout <µs>` | active/idle threshold | 5,000,000 |
| `--min-packets <n>` | minimum packets per exported flow | 2 |
| `--compat` | Java CICFlowMeter v4.0 teardown (first FIN closes the flow) | off |
| `--max-flows <n>` | cap the flow table; the oldest flow is exported early when full | 0 (no cap) |
| `--label <text>` | value of the `Label` column | `NeedManualLabel` |
| `--bpf <filter>` | BPF filter (live capture) | |
| `--hash-backend ahash\|siphash\|fxhash` | flow-table hash function | `ahash` |
| `--latency-profile` | print per-packet latency percentiles | off |
| `--no-ipv4`, `--no-ipv6` | skip IPv4 / IPv6 packets | |
| `-l, --list-interfaces` | list capture interfaces and exit | |
| `-q, --quiet`, `-v, --verbose` | less / more logging | |

Run `cicflowmeter --help` for the full list. Tests: `cargo test --release --no-default-features`.

## Reproducing the evaluation

The harness `evaluation/evaluate.py` runs every experiment and compares Rust-CICFlow with Java
CICFlowMeter v4.0, Python `cicflowmeter` 0.2.0 and NFStream 6.6.0. Run it from the repository root.

**Requirements:** Rust 1.98, Python 3.11, JDK 11 + Maven + git (to build Java CICFlowMeter), optionally
Wireshark `editcap`; about 45 GB of free disk for the datasets and engine output, and enough RAM for
the flood workloads (the reference laptop had 40 GB). Install the Python dependencies (the compared
Python engines are pinned there):

```bash
pip install -r evaluation/requirements.txt
```

**1. Check the recorded results** (seconds, no downloads): regenerate the tables and figures from the
data in `experiment-results/`.

```bash
python evaluation/evaluate.py figures --comparison experiment-results/rq1-rq2_cross-engine/comparison.json \
       --dos experiment-results/rq6_state-exhaustion/results.jsonl
```

**2. Set up**: build Rust-CICFlow and Java CICFlowMeter (commit `98a5eba`), download the CIC-IDS2017
Friday and Wednesday captures (22 GB, SHA-256 checked) and derive the synthetic and prefix workloads.

```bash
python evaluation/evaluate.py setup
```

**3. Run the experiments.** Outputs go to `eval-out/`; compare them with the recorded data of the same
experiment in [`experiment-results/`](experiment-results/README.md).

| Experiment | Command | Time on the laptop |
|---|---|---|
| RQ1–RQ3: throughput, memory, latency, multi-core scaling, hash back-ends | `python evaluation/evaluate.py rq1-3` | ~2.5 h |
| RQ4: feature fidelity to Java CICFlowMeter | `python evaluation/evaluate.py rq4` | ~30 min |
| RQ5: 480 corrupted captures + fuzzing | `python evaluation/evaluate.py rq5` | ~3 h |
| RQ6: SYN floods, port scan, elephant flows | `python evaluation/evaluate.py rq6` | ~3 h |
| Allocations per packet, `unsafe` inventory | `python evaluation/evaluate.py impl` | minutes |
| Tables and figures | `python evaluation/evaluate.py figures` | seconds |
| Everything in sequence | `python evaluation/evaluate.py all` | |

Subsets: `--engines`, `--workloads`, `--reps`, `--scenarios`, `--only` (see `evaluate.py <command> -h`).
Record counts and feature values should match the recorded ones; timings and memory depend on the machine, so
compare them as ratios between engines. Details, including how to build the pre-hardening version
for the RQ5/RQ6 comparison: [`evaluation/README.md`](evaluation/README.md).

## Repository layout

| Path | Content |
|---|---|
| `src/` | the engine and the `cicflowmeter` CLI |
| `tests/`, `benches/`, `examples/` | integration tests, benchmarks, API examples and the fuzzing harness |
| `evaluation/` | the evaluation harness and [reproduction guide](evaluation/README.md) |
| `experiment-results/` | the recorded data of every experiment, with summary tables and figures |
| `assets/` | figures |

## License

MIT (see [LICENSE](LICENSE)).
