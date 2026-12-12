# Rust-CICFlow

[![Rust](https://img.shields.io/badge/rust-1.98-orange.svg)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](experiment-results/implementation/unsafe_audit.md)
[![Speed-up vs Java](https://img.shields.io/badge/speed--up_vs_Java-7.5x--8.7x-blue.svg)](#rq1-throughput)
[![Corrupted captures](https://img.shields.io/badge/480_corrupted_captures-0_crashes-brightgreen.svg)](#rq5-malformed-input)

Rust-CICFlow is a flow-telemetry engine in safe Rust that computes the 84 bidirectional flow features
of CICFlowMeter, the extractor behind the CIC-IDS2017, CSE-CIC-IDS2018 and CIC-DDoS2019 intrusion-
detection benchmarks. It reads PCAP and PCAPNG captures (or a live interface), groups packets into
bidirectional flows and writes one CSV/JSON record per flow with the CIC column schema.

This repository accompanies the paper *Rust-CICFlow: Repairing the flow extractor behind
intrusion-detection benchmarks* (Karagiannis, Magkos, Ntantogian; submitted to Computers & Security)
and contains the engine, the evaluation harness, the measured results and the figures.

<p align="center">
  <img src="assets/throughput_comparison.svg" alt="End-to-end throughput per engine and workload" width="780"/>
  <br/>
  <img src="assets/state_exhaustion_memory.svg" alt="Peak memory under SYN floods, port scan and elephant flows" width="780"/>
</p>

## What it does

- **Same 84 features as CICFlowMeter.** Identifiers and timestamp; packet and byte counts and payload-
  length statistics per direction; flow and per-direction inter-arrival times; TCP flag counts; initial
  window sizes; rates; bulk, subflow and active/idle statistics. The CSV header matches the CIC files.
- **Fixed-size per-flow state.** Statistics are streaming accumulators (Welford/Chan–Golub–LeVeque), not
  packet lists, so memory follows the number of concurrent flows, not the length of the capture.
  Records are reclaimed on the capture clock after the 120 s flow timeout.
- **Two teardown rules.** The default mode closes a TCP connection only after a FIN from each side
  (or an RST, or the timeout), so one connection yields one record. `--compat` reproduces the legacy
  first-FIN rule of Java CICFlowMeter v4.0 so that published datasets can be regenerated and audited.
- **Valid output.** Rates of zero-duration flows are guarded (no `Infinity`/`NaN`), and in the default
  mode durations and inter-arrival times are never negative, even when packets arrive out of timestamp
  order. `--compat` keeps the raw timestamps, as Java does.
- **Bounded under attack.** `--max-flows N` caps the flow table: when it is full, the oldest flow is
  exported early, so memory stays bounded under SYN floods and scans (off by default, because early
  export changes the record population of a dataset).
- **Hardened input handling.** Record and block lengths and timestamps of the capture container are
  validated before any allocation; a malformed record ends the input while the open flows are still
  exported.
- **Memory safety.** `#![forbid(unsafe_code)]` in the library and the binary: the engine contains no
  `unsafe` code (the dependencies' `unsafe` code is inventoried in
  [`experiment-results/implementation/unsafe_audit.md`](experiment-results/implementation/unsafe_audit.md)).

## How it works

```mermaid
flowchart LR
    A["PCAP / PCAPNG file<br/>or live interface"] --> B["reader/<br/>container validation"]
    B --> C["packet/<br/>Ethernet, SLL, IPv4/6,<br/>TCP/UDP decoding"]
    C --> D["flow/key<br/>canonical 5-tuple"]
    D --> E["flow/hashtable<br/>flow table + expiry queue<br/>(optional --max-flows cap)"]
    E --> F["flow/stats, bulk, subflow<br/>streaming accumulators"]
    F --> G{"teardown<br/>FIN/FIN, RST,<br/>timeout, cap"}
    G -->|flow closed| H["writer/<br/>CSV, JSON, JSONL<br/>(CIC column order)"]
    G -->|still open| E
```

Each packet updates a fixed-size record: no packet is stored after it has been counted. With
`-r <directory>`, captures are processed in parallel (one file per thread); `benches/sharded_bench.rs`
measures the sharded in-memory flow table on 1–16 workers.

The two teardown rules differ only in when a TCP connection is closed:

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Open: first packet
    Open --> Exported: first FIN (--compat, Java v4.0 rule)
    Open --> HalfClosed: FIN from one side (default)
    HalfClosed --> Exported: FIN from the other side
    Open --> Exported: RST / timeout / --max-flows eviction
    HalfClosed --> Exported: RST / timeout
    Exported --> [*]
```

Under `--compat`, the packets that follow the first FIN (the peer's FIN and the final ACKs) open a new
record, as in Java CICFlowMeter.
That is why the default mode writes 23.9–30.2 % fewer records on CIC-IDS2017 (see RQ4).

## Build and use

Built and tested with Rust 1.98 (stable toolchain).

```bash
# Offline captures only (no libpcap/Npcap needed)
cargo build --release --no-default-features

# With live capture (-i): needs libpcap (Linux/macOS) or the Npcap SDK (Windows, wpcap.lib on LIB)
cargo build --release
```

```bash
# One capture, single-threaded, CSV output in ./output
target/release/cicflowmeter -r capture.pcap -o output --threads 1

# Legacy first-FIN rule, as Java CICFlowMeter v4.0
target/release/cicflowmeter -r capture.pcap -o output --compat

# Sensor use: bound the flow table to 500,000 flows
target/release/cicflowmeter -r capture.pcap -o output --max-flows 500000

# A directory of captures in parallel; JSON Lines output
target/release/cicflowmeter -r captures/ -o output --format jsonl --threads 8
```

Main options: `-r/--read` file or directory, `-o/--out-dir`, `-i/--interface` (live), `--format
csv|json|jsonl`, `-t/--threads`, `-f/--flow-timeout` (µs, default 120,000,000), `-a/--activity-timeout`
(µs, default 5,000,000), `--min-packets` (default 2), `--compat`, `--max-flows`, `--hash-backend
ahash|siphash|fxhash`, `--latency-profile`, `--label`, `--bpf` (live), `--no-ipv4`, `--no-ipv6`, `-q`.

Tests: `cargo test --release --no-default-features`.

## Turning a cyber-range exercise into a dataset

The paper's motivating use. A range records the traffic of an exercise and knows which host acted when;
Rust-CICFlow turns those captures into CIC-compatible flow records in one step per phase.

```bash
# 1. Store one capture directory per exercise phase (or split the capture by phase/attack step).
#    exercise/benign/*.pcap   exercise/recon/*.pcap   exercise/exploit/*.pcap ...

# 2. Extract each phase with its ground-truth label; files of a phase run in parallel.
for phase in benign recon exploit exfiltration; do
  target/release/cicflowmeter -r exercise/$phase -o dataset/$phase --label $phase --threads 8 -q
done

# 3. Optional: a legacy-form version, directly comparable with CIC-IDS2017 and its successors.
target/release/cicflowmeter -r exercise/benign -o dataset-compat/benign --label benign --compat -q
```

Each output CSV follows the CIC column order, with one record per TCP connection (both FINs, RST or the
120 s timeout) and only finite, non-negative values. On the paper's laptop, one full working day of
enterprise traffic (8.8-13.4 GB) took about 40 s per capture. The binary needs no JVM or Python
environment for offline files.

## Repository layout

| Path | Content |
|---|---|
| `src/` | the engine: reader and decoder (`reader/`, `packet/`), flow table, accumulators and teardown state machine (`flow/`), writers, CLI (`bin/main.rs`) |
| `tests/` | integration tests (parser, teardown, timeouts, features, concurrency, PCAP round trip) |
| `benches/` | `flow_bench` and `sharded_bench` (multi-core in-memory scaling, RQ3) |
| `examples/` | API examples, the fuzzing harness (`fuzz_harness.rs`, RQ5) and the allocation probe (`alloc_probe.rs`) |
| `evaluation/` | the evaluation harness: one entry point, `evaluate.py`, and four modules |
| `experiment-results/` | the measured data of every research question ([README](experiment-results/README.md)) |
| `assets/` | the figures shown in this README, drawn from `experiment-results/` |

## Reproducing the experiments

All results were measured on one laptop: ASUS ROG Zephyrus G14, AMD Ryzen 7 6800HS (8 cores / 16
threads), 40 GB DDR5-4800, NVMe SSD, Windows 11 Pro 23H2, Python 3.11, Temurin JDK 11, Rust 1.98.
The harness is cross-platform, but the paper's numbers come from Windows; absolute times on other
hardware will differ, while the ratios between engines should be close.

```mermaid
flowchart LR
    S["evaluate.py setup<br/>build engines,<br/>download + derive inputs"] --> R13["rq1-3<br/>throughput, memory,<br/>latency, scaling, hash"]
    S --> R4["rq4<br/>fidelity to Java"]
    S --> R5["rq5<br/>corrupted corpus<br/>+ fuzzing"]
    S --> R6["rq6<br/>floods, scans,<br/>elephant flows"]
    S --> IM["impl<br/>allocations,<br/>unsafe inventory"]
    R13 --> FIG["figures<br/>tables + plots"]
    R6 --> FIG
    FIG --> OUT[("eval-out/")]
    R4 --> OUT
    R5 --> OUT
    IM --> OUT
```

### Step 0: check the recorded results (seconds, no downloads)

The measured data of the paper is in `experiment-results/`. To regenerate the tables and figures of
the [Results](#results) section from it, without running any engine (output in `eval-out/`):

```bash
git clone https://github.com/dr-skaragiannis/Rust-CICFlow.git
cd Rust-CICFlow
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r evaluation/requirements.txt
python evaluation/evaluate.py figures --comparison experiment-results/rq1-rq2_cross-engine/comparison.json \
       --dos experiment-results/rq6_state-exhaustion/results.jsonl
python evaluation/evaluate.py rq5 --analyze --results experiment-results/rq5_malformed-input/corpus_measured_build/results.jsonl \
       experiment-results/rq5_malformed-input/corpus_hardened_build/results.jsonl
python evaluation/evaluate.py rq6 --summarize --plot --results experiment-results/rq6_state-exhaustion/results.jsonl
```

### Step 1: prerequisites

| Tool | Version used | Needed for |
|---|---|---|
| Rust toolchain (`rustup`, `cargo`) | 1.98 stable | Rust-CICFlow, benches, fuzzer |
| Python | 3.11 | harness, Python `cicflowmeter` 0.2.0, NFStream 6.6.0 (`evaluation/requirements.txt`) |
| JDK, Maven, `git` | Temurin 11 | Java CICFlowMeter v4.0 (cloned and built from source by `setup`) |
| Wireshark `editcap` (optional) | any | 500k-packet prefixes (otherwise a slower `dpkt` fallback) |
| Disk | tens of GB free | CIC-IDS2017 captures (22 GB), RQ6 attack captures (about 13 GB), engine output |
| RAM | 40 GB on the laptop | RQ6 engines reach 14 GiB (NFStream); the Python engine is stopped at its time budget |

Live capture (`-i`) is not used by any experiment; the default build is offline only.

### Step 2: build the engines and fetch the inputs

```bash
python evaluation/evaluate.py setup          # all of the steps below, in order
# or one step at a time:
python evaluation/evaluate.py setup --build     # cargo build --release (Rust-CICFlow)
python evaluation/evaluate.py setup --java      # clone and build Java CICFlowMeter at commit 98a5eba
python evaluation/evaluate.py setup --download  # CIC-IDS2017 Friday + Wednesday captures (22 GB, SHA-256 checked)
python evaluation/evaluate.py setup --inputs    # synthetic 50k trace and the 500k-packet prefixes
```

The two small captures of the RQ1 workloads and the RQ5 seeds (`tests/data/sample_traffic.pcap`,
`tests/data/real_traffic.pcap`) are part of the repository; see
[`tests/data/README.md`](tests/data/README.md) for their origin and SHA-256 values.

### Step 3: run the research questions

Each research question is one subcommand; without flags it runs all of its steps. Outputs go to
`eval-out/` (override with `RCF_OUT`; inputs with `RCF_DATA`). `rq1-3` skips runs already recorded,
so it can be restarted after an interruption (`--fresh` starts over).
`python evaluation/evaluate.py all` runs setup, every research question and the figures in sequence.

| RQ | Command | What it runs | Time on the laptop |
|---|---|---|---|
| RQ1–RQ3 | `python evaluation/evaluate.py rq1-3` | four engines on seven workloads (by default 3/1/5 runs for small/prefix/full captures; the Python engine once per full capture), tables and figures; `--latency-profile` runs; `sharded_bench` 1–16 workers; three hash back-ends | about 2.5 h, dominated by Java on the full captures and the Python engine |
| RQ4 | `python evaluation/evaluate.py rq4` | Java, Rust `--compat` and Rust default on the full captures; pairing, feature comparison, concordance by family, NMAE, flow population; `--published-csv DIR` counts non-finite rates in the official CSV files | about 30 min |
| RQ5 | `python evaluation/evaluate.py rq5` | seeds and the 480-file corrupted corpus; all engines on every file; fuzzing (`cargo run --profile fuzz --example fuzz_harness`, 30 min file + 10 min frame); outcome analysis | about 3 h |
| RQ6 | `python evaluation/evaluate.py rq6` | five attack captures (about 13 GB); all engines, three runs each (Python one); summary table and memory-over-time figure | about 3 h |
| §4 | `python evaluation/evaluate.py impl` | counting-allocator probe and `unsafe` inventory | minutes |
| figures | `python evaluation/evaluate.py figures` | tables and figures from recorded results | seconds |

Useful variations:

```bash
python evaluation/evaluate.py rq1-3 --engines rust java --workloads friday wednesday --reps 5
python evaluation/evaluate.py rq1-3 --only latency scaling hash
python evaluation/evaluate.py rq5 --fuzz --file-seconds 1800 --frame-seconds 600 --threads 14
python evaluation/evaluate.py rq6 --scenarios syn_burst --engines rust rust_cap java
```

### Step 4: compare with the paper

Each command writes its tables (Markdown/CSV/LaTeX), JSON results and figures to `eval-out/`. Compare
them with the recorded files of the same research question in `experiment-results/` (the folder names
match the RQs) and with the tables in the [Results](#results) section below. Record counts and feature
values do not depend on the machine; timings and peak memory do, so compare those as ratios between
engines.

To compare against the build before hardening (RQ5 "measured build", RQ6 "before hardening"), build a
second copy of the source with the hardening patch reverted and point `RCF_RUST_HEAD` to its binary:

```bash
git worktree add ../rust-cicflow-measured HEAD
cd ../rust-cicflow-measured
git apply -R experiment-results/implementation/hardening.diff
cargo build --release --no-default-features
export RCF_RUST_HEAD="$PWD/target/release/cicflowmeter"   # Windows: set RCF_RUST_HEAD=...\cicflowmeter.exe
cd -
```

`rq5 --equivalence
--compat-reference DIR` checks that the hardened revision reproduces the `--compat` output of an older
build stored as `DIR/<capture>/<capture>.pcap_Flow.csv`, and that its default mode keeps the record
population of `RCF_RUST_HEAD`.

### Which revision produced which numbers

RQ1–RQ4 were measured with an earlier build than this revision; three default-mode fixes made after
those runs change default-mode record counts by about 0.4 % and leave `--compat` output unchanged. RQ5,
RQ6 and the allocation measurements use this hardened revision (container validation, flow-table cap,
expiry-queue compaction, export of open flows after a malformed record, monotone per-flow timestamps;
see [`experiment-results/implementation/hardening.diff`](experiment-results/implementation/hardening.diff)).
On both full CIC-IDS2017 captures the hardened revision reproduces the `--compat` output of the measured
build byte for byte (753,238 and 868,519 records) and keeps the default-mode record population; only the
502 and 744 records that contain out-of-order packets change
([`equivalence_full_captures.txt`](experiment-results/rq5_malformed-input/equivalence_full_captures.txt)).

### Methodology notes

- Every engine runs through its own offline interface in a separate process; wall time and peak RSS of
  the whole process tree are sampled (10 ms for RQ1–RQ2, 20 ms for RQ5, 50 ms for RQ6). Engine order is
  rotated per repetition.
- The Python engines run through `evaluate.py _driver`, which calls the package exactly as its own
  command line does. On Windows the `cicflowmeter` CLI's BPF pre-filter needs an external `tcpdump`, so
  it is dropped; `FlowSession` discards non-TCP/UDP packets itself, so the flow set is unchanged.
- The fuzzer has no coverage feedback (libFuzzer/AFL need a Linux or MSVC toolchain); it is a mutation
  fuzzer with structure-aware operators, built with overflow checks and unwinding panics.
- Failed, crashed or budget-exceeded runs are recorded as such and never imputed.

## Results

Every number comes from a recorded run in [`experiment-results/`](experiment-results/); nothing is
extrapolated. Engines: **Java CICFlowMeter** v4.0 (commit `98a5eba`, Temurin 11, `-Xms256m -Xmx4g
-XX:+UseG1GC`), **Python `cicflowmeter`** 0.2.0, **NFStream** 6.6.0 (`statistical_analysis=True,
n_meters=1`) and **Rust-CICFlow** (`--threads 1`), all single-threaded unless stated.

### At a glance

| | Java CICFlowMeter | Python cicflowmeter | NFStream | Rust-CICFlow |
|---|---|---|---|---|
| Throughput, full captures (pkt/s) | 28,996–45,075 | budget exceeded | 79,412–158,008 | **251,591–336,232** |
| Peak memory, full captures | 1.3–1.6 GiB | > 4 GiB when stopped | 0.4–1.0 GiB | 0.6 GiB |
| Records removed by the symmetric teardown | — | — | — | 23.9–30.2 % |
| `--compat` identical feature values (matched records) | reference | — | — | 95.0 % / 91.7 % |
| 480 corrupted captures: crashes / > 1 GiB / invalid output | 0 / 0 / 53 | 14 / 43 / 23 | 0 / 0 / 0 | **0 / 0 / 0** (hardened) |
| 3 M-flow SYN burst, peak memory | out of memory | > 5 GiB when stopped | 13.7 GiB | 7.6 GiB; **1.6 GiB** with `--max-flows 500000` |

### RQ1: Throughput

<p align="center"><img src="assets/speedup_full_captures.svg" alt="Speed-up of Rust-CICFlow on the full captures" width="640"/></p>

<details>
<summary>Table: packets/s per engine and workload</summary>

Small captures: median of three runs; prefixes: one run; full captures: median of five runs (six for
Java and Rust-CICFlow). "—": the Python run exceeded its 15-minute budget.
Source: `experiment-results/rq1-rq2_cross-engine/comparison.json`, `summary.csv`.

| Workload | Packets | Java | Python | NFStream | Rust-CICFlow |
|---|---:|---:|---:|---:|---:|
| CIC sample | 43 | 30 | 11 | 27 | 1,051 |
| Real mixed (Linux cooked v2) | 402 | 272 | 101 | 267 | 9,393 |
| Synthetic 50k | 50,000 | 25,895 | 1,030 | 29,301 | 316,656 |
| Friday (500k prefix) | 500,000 | 68,942 | 1,196 | 94,951 | 368,677 |
| Wednesday (500k prefix) | 500,000 | 91,851 | 1,275 | 136,863 | 401,445 |
| Friday (full, 8.84 GB) | 9,997,874 | 28,996 | — | 79,412 | 251,591 |
| Wednesday (full, 13.42 GB) | 13,788,878 | 45,075 | — | 158,008 | 336,232 |

Rust-CICFlow is 8.7× (Friday) and 7.5× (Wednesday) faster than Java and 3.2× and 2.1× faster than
NFStream on the full captures (median times 39.7 s / 41.0 s against 344.8 s / 305.9 s for Java).

</details>

### RQ2: Memory and per-packet latency

<p align="center"><img src="assets/memory_comparison.svg" alt="Peak resident memory per engine and workload" width="780"/></p>

<details>
<summary>Tables: peak RSS and per-packet latency</summary>

Peak RSS (MiB). Python full-capture runs were stopped at the 15-minute budget at 4,176 and 4,340 MiB.
Source: `experiment-results/rq1-rq2_cross-engine/summary.csv`.

| Workload | Java | Python | NFStream | Rust-CICFlow |
|---|---:|---:|---:|---:|
| CIC sample | 126 | 152 | 178 | 7 |
| Real mixed | 130 | 157 | 178 | 8 |
| Synthetic 50k | 288 | 440 | 182 | 18 |
| Friday (prefix) | 483 | 2,162 | 221 | 38 |
| Wednesday (prefix) | 475 | 3,832 | 186 | 20 |
| Friday (full) | 1,367 | — | 991 | 602 |
| Wednesday (full) | 1,647 | — | 370 | 625 |

Per-packet latency of Rust-CICFlow (µs; maximum in ms), mean of three `--latency-profile` runs;
percentiles are histogram bucket upper bounds.
Source: `experiment-results/rq2-rq3_latency-scaling-hash/throughput.json`.

| Capture | p50 | p90 | p99 | p99.9 | Max (ms) |
|---|---:|---:|---:|---:|---:|
| Friday | 2.0 | 3.0 | 19.7 | 32.7 | 94.1 |
| Wednesday | 2.0 | 3.0 | 19.3 | 31.3 | 103.8 |

</details>

### RQ3: Multi-core scaling and hash back-ends

<p align="center"><img src="assets/multicore_scaling.svg" alt="Sharded flow-table scaling, 1 to 16 workers" width="640"/></p>

Sharded in-memory throughput on 2,000,000 synthetic packets (mean of five runs).
Source: `experiment-results/rq2-rq3_latency-scaling-hash/scaling.json`.

| Workers | Mpps | Speed-up | Efficiency |
|---:|---:|---:|---:|
| 1 | 0.386 | 1.0× | 1.00 |
| 2 | 0.703 | 1.8× | 0.91 |
| 4 | 1.213 | 3.1× | 0.79 |
| 8 | 2.078 | 5.4× | 0.67 |
| 16 | 2.970 | 7.7× | 0.48 |

Hash back-ends end to end on the synthetic trace (three runs): AHash 288,213, SipHash 287,328,
FxHash 314,452 packets/s, with identical features (`hash_ablation.json`).

### RQ4: Fidelity to Java CICFlowMeter

<p align="center">
  <img src="assets/teardown_records.svg" alt="Flow records under the two teardown rules" width="640"/>
  <br/>
  <img src="assets/feature_concordance.png" alt="Java vs Rust-CICFlow --compat agreement per feature family" width="780"/>
</p>

Java vs Rust-CICFlow `--compat`, records paired on the canonical five-tuple and start time (unique
keys only). Source: `experiment-results/rq4_fidelity/concordance_summary.json`, `parity_nmae.csv`.

| Capture | Java flows | Rust flows | Matched | Matched (% of Java) | Exact (of 76) | Concordant (r > 0.999) | Identical values | Mean r | Median NMAE |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Friday | 695,256 | 753,238 | 595,683 | 85.7 % | 6 | 38 | 95.0 % | 0.971 | 0.49 % |
| Wednesday | 777,036 | 868,519 | 427,236 | 55.0 % | 6 | 27 | 91.7 % | 0.949 | 0.90 % |

The same engine writes 753,238 / 868,519 records with the single-FIN rule (`--compat`) and 573,290 /
606,299 with the symmetric rule (default): the symmetric rule removes 23.9 % and 30.2 % of the
records. The published CIC-IDS2017 `MachineLearningCSV` files contain 2,867 records with an infinite
Flow Packets/s (1,358 of them also with an undefined Flow Bytes/s).

### RQ5: Malformed input

Fuzzing (in-process mutation fuzzer, 14 threads). Source: `experiment-results/rq5_malformed-input/fuzz_*.txt`.

| Build | Mode | Duration | Executions | Distinct findings |
|---|---|---:|---:|---:|
| measured | file | 10 min | 5,435,189 | 6 (1 abort, 1 unbounded allocation, 4 timestamp overflows) |
| measured | frame | 10 min | 975,747,270 | 0 |
| hardened | file | 30 min | 19,582,880 | 0 |
| hardened | frame | 10 min | 1,139,768,208 | 0 |

<p align="center"><img src="assets/malformed_input_outcomes.svg" alt="Outcomes on 480 corrupted captures" width="780"/></p>

480 corrupted captures (60 per defect class); no engine hung.
Source: `experiment-results/rq5_malformed-input/robustness_summary.md`.

| Engine | Completed | Rejected | Unsupported | Crash | > 1 GiB (max) | Invalid output |
|---|---:|---:|---:|---:|---:|---:|
| Java CICFlowMeter | 385 | 35 | 60 (no PCAPNG) | 0 | 0 | 53 |
| Python `cicflowmeter` | 438 | 28 | 0 | 14 | 43 (2.2 GiB) | 23 |
| NFStream | 442 | 38 | 0 | 0 | 0 | 0 |
| Rust-CICFlow, measured build | 374 | 106 | 0 | 0 | 9 (4.0 GiB) | 48 |
| Rust-CICFlow, hardened | 462 | 18 | 0 | 0 | 0 | 0 |

### RQ6: State exhaustion

<p align="center"><img src="assets/dos_memory.png" alt="Resident memory over time under the sustained SYN flood" width="560"/></p>

Peak RSS and wall time (median of three runs; Python one run with a 15-minute budget). OOM: the Java
engine stopped with `OutOfMemoryError` at its 4 GiB heap and wrote no records.
Source: `experiment-results/rq6_state-exhaustion/dos_summary.md`, `results.jsonl`.

| Workload (packets) | Java | Python | NFStream | Rust (before hardening) | Rust (hardened) | Rust (`--max-flows 500000`) |
|---|---|---|---|---|---|---|
| SYN burst (3.0 M) | OOM (4.3 GiB, 32 s) | stopped, 5.2 GiB | 13.7 GiB, 257 s | 7.6 GiB, 20 s | 7.6 GiB, 26 s | **1.6 GiB, 14 s** |
| SYN sustained (3.0 M) | OOM (4.3 GiB, 35 s) | stopped, 5.2 GiB | 3.0 GiB, 247 s | 2.6 GiB, 13 s | 2.7 GiB, 13 s | **1.6 GiB, 13 s** |
| Port scan (2.0 M) | 0.24 GiB, 270 s | stopped, 4.1 GiB | 4.8 GiB, 101 s | 92 MiB, 15 s | **16 MiB, 16 s** | **16 MiB, 16 s** |
| Elephant and mice (6.0 M) | OOM (4.3 GiB, 77 s) | stopped, 13.3 GiB | 4.6 GiB, 190 s | 4.0 GiB, 56 s | 4.0 GiB, 61 s | **2.0 GiB, 58 s** |
| Elephant (5.0 M) | 1.9 GiB, 41 s | stopped at 746 s, 23.2 GiB | 178 MiB, 20 s | 16 MiB, 9 s | **16 MiB, 10 s** | **16 MiB, 9 s** |

The Python elephant run was stopped by hand at 746 s, at 23.2 GiB, to protect the host.

### Implementation measurements (paper Section 4)

Source: `experiment-results/implementation/alloc_probe/*.txt`, `implementation/unsafe_audit.md`.

| Measurement | Value |
|---|---|
| Heap allocations per packet | 13 (short-lived; not zero-copy) |
| Bytes allocated per packet | 547–1,662 (depends on frame size) |
| Live heap per active flow (3 M half-open flows) | 1.65 kB, including hash table and expiry queue |
| Live heap over one flow of 3,000,000 packets | constant 5.4 kB |
| `unsafe` in the crate | 0 lines (`#![forbid(unsafe_code)]`) |
| `unsafe` in the 72 dependency crates of the offline build | 20,354 lines (83 % OS bindings: `windows-sys`, `libc`); 22 crates have none |
| `unsafe` in the optional live-capture binding (`pcap`) | 112 lines |

## License

MIT (see `LICENSE`).
