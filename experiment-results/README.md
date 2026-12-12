# Experiment results

Measured data behind every number of the paper, all recorded on one laptop (ASUS ROG Zephyrus G14,
AMD Ryzen 7 6800HS, 40 GB, Windows 11 Pro). No server or cloud measurements are included or cited.
Summary tables and figures: [Results](#results) below. Each folder can be re-analysed with
`evaluation/evaluate.py` (commands below).

| Folder | Research question | Main files |
|---|---|---|
| `rq1-rq2_cross-engine/` | RQ1 throughput, RQ2 memory | `comparison.json` (every run: engine, workload, repetition, seconds, peak RSS, flows, exit code, timeout flag), `summary.csv/json` (medians and maxima), `tab_*.tex` (generated tables), `paper_tables/` (the tables as printed), `packet_counts.json` |
| `rq2-rq3_latency-scaling-hash/` | RQ2 latency, RQ3 scaling and hash back-ends | `throughput.json` (per-run `--latency-profile` percentiles), `scaling.json` (`sharded_bench`, 2 M packets, 40,000 flows, 1–16 workers, 5 runs), `hash_ablation.json`, `RESULTS_20Oct.md` (campaign notes) |
| `rq4_fidelity/` | RQ4 | `<capture>_parity.json` and `<capture>_features.csv` (per-feature comparison, Java vs `--compat`), `concordance_groups.csv`, `concordance_summary.json`, `parity_nmae.csv/md` (normalised MAE), `README_repro.md` |
| `rq5_malformed-input/` | RQ5 | `corpus_measured_build/`, `corpus_hardened_build/`, `control_seeds/` (`results.jsonl`: one line per engine and input), `robustness_summary.md`, `fuzz_*.txt/.log` (campaign summaries and progress), `fuzz_findings_measured_build/` (reproducers and panic messages), `replay_findings*.md`, `equivalence_full_captures.txt` |
| `rq6_state-exhaustion/` | RQ6 | `results.jsonl` (per run: peak RSS, time, records, exit code, OOM/timeout flags and an RSS time series), `dos_summary.md`, `results_dos.log` |
| `implementation/` | Section 4 | `alloc_probe/*.txt` (allocations per packet, live heap per flow), `unsafe_audit.md`, `hardening.diff` (the hardened revision against commit `4035150`) |
| `campaigns/` | earlier laptop campaigns | Java vs Rust on the full captures with GC logs (`20260925-133053_*`), the Python memory-limit run (`20260925-140000_*`), the Rust/Python runs of September (`2026092*_Local_Computer`) and the default-mode fix check (`20261201_*`); reports and raw JSON only |

## Re-analysing the recorded data

```bash
# RQ1/RQ2 tables and figures from the recorded runs
python evaluation/evaluate.py figures --comparison experiment-results/rq1-rq2_cross-engine/comparison.json
# RQ5 outcome table (reproduces robustness_summary.md)
python evaluation/evaluate.py rq5 --analyze --results \
    experiment-results/rq5_malformed-input/corpus_measured_build/results.jsonl \
    experiment-results/rq5_malformed-input/corpus_hardened_build/results.jsonl
# RQ6 table and figure (reproduces dos_summary.md)
python evaluation/evaluate.py rq6 --summarize --plot --results experiment-results/rq6_state-exhaustion/results.jsonl
```

## Notes

- `rq1-rq2_cross-engine/comparison.json` is the harness output with 13 rows of an exploratory Zeek run
  removed (Zeek is not part of the paper's comparison); all other rows are unchanged. The Python engine
  was run once per full capture and stopped at its 15-minute budget.
- Builds of Rust-CICFlow. *Measured build*: the release binary of 20 October 2026 used for RQ1–RQ4.
  *Before hardening*: commit `4035150` (30 November 2026, the three default-mode fixes; `--compat` output
  identical to the measured build). *Hardened*: this repository's revision.
- In `rq5_malformed-input/corpus_*/results.jsonl`, `rust` = measured build and `rust_patched` = hardened.
  The pre-hardening fuzzing campaign (`fuzz_prefix_*`) was built from commit `4035150`
  (`fuzz_prefix_commit.txt`); its reproducers were replayed on both (`replay_findings.md`).
- In `rq6_state-exhaustion/results.jsonl`, `rust_head` = before hardening (`4035150`), `rust` = hardened,
  `rust_cap` = hardened with `--max-flows 500000`. The single Python run on the `elephant` workload was
  stopped by hand at 746 s (23.2 GiB) to protect the host; its exit code is recorded as `4294967295` (-1).
- Package versions: Python `cicflowmeter` 0.2.0 and NFStream 6.6.0 throughout; Scapy 2.5.0 for RQ1–RQ2
  and 2.6.1 for RQ5–RQ6.
- `campaigns/` contains earlier runs kept for traceability. The paper's tables are taken from the RQ
  folders above, not from these campaigns.

## Not included (size or licence)

| Item | Size | How to obtain or regenerate |
|---|---:|---|
| CIC-IDS2017 Friday and Wednesday captures | 8.8 GB + 13.4 GB | `evaluate.py setup --download` (revision-pinned, SHA-256 checked) |
| 500k-packet prefixes of those captures | 0.5 + 0.7 GB | `evaluate.py setup --inputs` |
| Per-run flow CSVs of every engine (RQ1, RQ4) | about 3.5 GB | rerun `rq1-3` / `rq4 --extract` |
| Attack captures of RQ6 | about 13 GB | `evaluate.py rq6 --prepare` (deterministic; regenerated files are byte-identical) |
| Robustness seeds and the 480-file corpus | 1 MB | `evaluate.py rq5 --prepare` (deterministic; needs the two captures of `tests/data/README.md`) |
| Per-run work directories (logs, outputs) of RQ5/RQ6 | about 140 MB | rerun the step |

No result file exceeded the 50 MB limit of this folder.

## Results

Every number comes from a recorded run in [`experiment-results/`](./); nothing is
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

<p align="center"><img src="../assets/speedup_full_captures.svg" alt="Speed-up of Rust-CICFlow on the full captures" width="640"/></p>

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

<p align="center"><img src="../assets/memory_comparison.svg" alt="Peak resident memory per engine and workload" width="780"/></p>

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

<p align="center"><img src="../assets/multicore_scaling.svg" alt="Sharded flow-table scaling, 1 to 16 workers" width="640"/></p>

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
  <img src="../assets/teardown_records.svg" alt="Flow records under the two teardown rules" width="640"/>
  <br/>
  <img src="../assets/feature_concordance.png" alt="Java vs Rust-CICFlow --compat agreement per feature family" width="780"/>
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

<p align="center"><img src="../assets/malformed_input_outcomes.svg" alt="Outcomes on 480 corrupted captures" width="780"/></p>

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

<p align="center"><img src="../assets/dos_memory.png" alt="Resident memory over time under the sustained SYN flood" width="560"/></p>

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
