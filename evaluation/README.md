# Reproducing the experiments

The harness `evaluate.py` runs every experiment of the paper. Run all commands from the repository
root.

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

## Step 0: check the recorded results (seconds, no downloads)

The measured data of the paper is in `experiment-results/`. To regenerate the tables and figures of
the [results tables](../experiment-results/README.md#results) from it, without running any engine (output in `eval-out/`):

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

## Step 1: prerequisites

| Tool | Version used | Needed for |
|---|---|---|
| Rust toolchain (`rustup`, `cargo`) | 1.98 stable | Rust-CICFlow, benches, fuzzer |
| Python | 3.11 | harness, Python `cicflowmeter` 0.2.0, NFStream 6.6.0 (`evaluation/requirements.txt`) |
| JDK, Maven, `git` | Temurin 11 | Java CICFlowMeter v4.0 (cloned and built from source by `setup`) |
| Wireshark `editcap` (optional) | any | 500k-packet prefixes (otherwise a slower `dpkt` fallback) |
| Disk | tens of GB free | CIC-IDS2017 captures (22 GB), RQ6 attack captures (about 13 GB), engine output |
| RAM | 40 GB on the laptop | RQ6 engines reach 14 GiB (NFStream); the Python engine is stopped at its time budget |

Live capture (`-i`) is not used by any experiment; the default build is offline only.

## Step 2: build the engines and fetch the inputs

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
[`tests/data/README.md`](../tests/data/README.md) for their origin and SHA-256 values.

## Step 3: run the research questions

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

## Step 4: compare with the paper

Each command writes its tables (Markdown/CSV/LaTeX), JSON results and figures to `eval-out/`. Compare
them with the recorded files of the same research question in `experiment-results/` (the folder names
match the RQs) and with the [results tables](../experiment-results/README.md#results). Record counts and feature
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

## Which revision produced which numbers

RQ1–RQ4 were measured with an earlier build than this revision; three default-mode fixes made after
those runs change default-mode record counts by about 0.4 % and leave `--compat` output unchanged. RQ5,
RQ6 and the allocation measurements use this hardened revision (container validation, flow-table cap,
expiry-queue compaction, export of open flows after a malformed record, monotone per-flow timestamps;
see [`experiment-results/implementation/hardening.diff`](../experiment-results/implementation/hardening.diff)).
On both full CIC-IDS2017 captures the hardened revision reproduces the `--compat` output of the measured
build byte for byte (753,238 and 868,519 records) and keeps the default-mode record population; only the
502 and 744 records that contain out-of-order packets change
([`equivalence_full_captures.txt`](../experiment-results/rq5_malformed-input/equivalence_full_captures.txt)).

## Methodology notes

- Every engine runs through its own offline interface in a separate process; wall time and peak RSS of
  the whole process tree are sampled (10 ms for RQ1–RQ2, 20 ms for RQ5, 50 ms for RQ6). Engine order is
  rotated per repetition.
- The Python engines run through `evaluate.py _driver`, which calls the package exactly as its own
  command line does. On Windows the `cicflowmeter` CLI's BPF pre-filter needs an external `tcpdump`, so
  it is dropped; `FlowSession` discards non-TCP/UDP packets itself, so the flow set is unchanged.
- The fuzzer has no coverage feedback (libFuzzer/AFL need a Linux or MSVC toolchain); it is a mutation
  fuzzer with structure-aware operators, built with overflow checks and unwinding panics.
- Failed, crashed or budget-exceeded runs are recorded as such and never imputed.
