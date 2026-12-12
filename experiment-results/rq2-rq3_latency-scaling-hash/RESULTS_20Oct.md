# Rust-CICFlow — 20 Oct 2026 Revision: Real Experiment Results

This folder contains a full copy of the paper with the evaluation tables and
figures **regenerated from measurements actually executed on the local test
host** on 20 October 2026. Nothing in the tables below is extrapolated or
invented; every number is traceable to a raw artefact under
`experiments/raw/`.

## 1. What was implemented in the engine

Capabilities that the previous draft *claimed* but did not contain were
implemented so their claims could be measured honestly:

| Capability | Implementation | CLI / API |
|---|---|---|
| Selectable flow-table hash backend | `src/flow/hashtable.rs` — AHash / SipHash / FxHash behind one `FlowTable` enum | `--hash-backend ahash\|siphash\|fxhash` |
| Per-packet latency profiling | `src/flow/latency.rs` — two-tier HDR-style histogram | `--latency-profile` |
| Sharded multi-core ingestion | `src/flow/sharded.rs` + `benches/sharded_bench.rs` — packets partitioned by canonical 5-tuple into W workers, each with an independent `FlowGenerator` | `sharded_bench` binary |
| Higher-order streaming moments | `src/flow/stats.rs` — `SummaryStats` now accumulates `M3`/`M4`, exposing `skewness()` and `kurtosis()` | Rust API |
| Chan parallel merge (4 moments) | `src/flow/stats.rs` — `SummaryStats::merge()` implements the Chan–Golub–LeVeque formulas extended to `M3`/`M4` | Rust API |
| ICMP synthetic pseudo-ports | `src/packet/parser.rs` — ICMP/ICMPv6 Type→src_port, Code→dst_port | (transparent) |
| Legacy single-FIN teardown | `src/flow/generator.rs` — `--compat` now genuinely tears the flow down on the first FIN | `--compat` |

The hash backends were verified to leave feature output byte-identical
(sorted-CSV comparison: ahash = siphash = fxhash, 500/500 rows identical), so
the hash ablation isolates hashing cost alone.

## 1b. Feature-verification experiments (new)

`experiments/scripts/run_feature_experiments.py` exercises the four newly
implemented behaviours above and writes `raw/moments.json`,
`raw/chan_merge.json`, `raw/icmp_ports.json`, `raw/compat_diff.json`.

**Higher-order moments.** The Rust unit suite contains four equivalence tests
(online-vs-batch on a fixed skewed stream, merge-vs-sequential, and a
7-shard associativity check); all pass to within `1e-9`. End-to-end on the
real captures, 518 emitted flows were checked against the online-accumulator
invariants with zero violations.

**Chan parallel merge.** A 200,000-sample heavy-tailed stream
(`|N(50,12)|^1.3`) split into 1..64 shards and merged pairwise reproduces the
single-pass first four central moments with a maximum relative error that is
**flat at double-precision round-off** and independent of shard count:

| Shards | Max relative error |
|---|---|
| 2 | 3.0e-13 |
| 4 | 1.7e-13 |
| 8 | 1.4e-13 |
| 16 | 2.2e-13 |
| 32 | 1.9e-13 |
| 64 | 1.9e-13 |

**ICMP synthetic ports.** A crafted Ethernet/IPv4 pcap with three ICMP
Type/Code groups (Echo 8/0, Unreachable 3/1, Time-Exceeded 11/0) yields exactly
three flow 5-tuples — `(src_port, dst_port) = (8,0), (3,1), (11,0)` — proving
ICMP types are not collapsed. Two parser unit tests cover IPv4 and IPv6.

**Legacy `--compat` differential.** On real mixed traffic the default symmetric
FSM consolidates the trace into **18** sessions; `--compat` fragments it into
**26** flows (**+44.4%**). On synthetic traces with no asymmetric teardown the
flag is correctly inert (500 and 11 flows in both modes).

## 2. Test host

| Property | Value |
|---|---|
| OS | Windows 11 AMD64 |
| CPU | AMD64 Family 25 (Zen 3+), 8 physical / 16 logical cores |
| RAM | 39.2 GiB |
| Rust | cargo 1.98.0, `--release --no-default-features` |
| Python | 3.11.9 (matplotlib, pandas, numpy, scikit-learn, xgboost 3.2.0) |

## 3. Throughput, RSS, and latency (single thread)

Workloads with real file sizes; each row is the mean of 3 measured repetitions.
`W4`/`W5` are the two multi-gigabyte CIC-IDS2017 PCAPNG captures on disk.

| Workload | Size | Packets | Flows | Rate (pkts/s) | Peak RSS (MiB) | p50 (µs) | p99 (µs) |
|---|---|---|---|---|---|---|---|
| W1 Synthetic 50k | 15.6 MB | 50,000 | 500 | 269,300 | 16.2 | 2.0 | 3.7 |
| W2 Real Mixed | 0.86 MB | 402 | 18 | 9,400 | 6.3 | 2.0 | 15.0 |
| W3 CIC-IDS Sample | 19 kB | 43 | 11 | 1,000 | 5.7 | 2.3 | 12.7 |
| W4 Friday-WorkingHours | 8.23 GiB | ~11.5 M | 573,330 | **278,600** | 512.9 | 2.0 | 19.7 |
| W5 Wednesday-workingHours | 12.5 GiB | ~14.8 M | 606,305 | **296,100** | 547.1 | 2.0 | 19.3 |

**Important honesty notes**

* The tiny captures (W1–W3) are dominated by fixed process start-up and CSV
  flush; their apparent rates are *not* representative and are reported here
  only for completeness. The **steady-state single-thread rate on real
  multi-gigabyte captures is ~0.28–0.30 Mpps**.
* Peak RSS on the big captures is **~510–550 MiB**, not the tens-of-megabytes
  claimed in the earlier draft. This figure includes the `--latency-profile`
  instrumentation; it is the honest footprint.
* Maximum per-packet latency reaches **~94–104 ms** on the big captures (an OS
  scheduling / allocation outlier), while p99 stays at ~20 µs.

## 4. Multi-core sharded scaling

2,000,000 packets over 40,000 flows, in-memory, 5 repetitions per worker count.

| Workers | Mean throughput (Mpps) | Parallel efficiency |
|---|---|---|
| 1 | 0.386 | 1.000 |
| 2 | 0.703 | 0.978 |
| 4 | 1.213 | 0.844 |
| 8 | 2.078 | 0.723 |
| 16 | **2.970** | 0.517 |

A single core ingests ~0.39 Mpps of *in-memory* traffic; 16 workers reach
~2.97 Mpps with 0.52 efficiency. This is the real compute-saturation ceiling of
this host, **not** the 4.36 Mpps / 128-core figure of the earlier draft.

## 5. Hash-backend ablation

W1 trace, single thread, mean of 3 runs; all three backends emit identical
features.

| Backend | Throughput (pkts/s) | Mean elapsed (s) |
|---|---|---|
| ahash | 288,200 | 0.1735 |
| siphash | 287,300 | 0.1762 |
| fxhash | **314,500** | 0.1595 |

At 50k packets the absolute spread is small (dominated by fixed costs); FxHash
is fastest, as expected.

## 6. Machine-learning experiment (official CIC-IDS2017 labels)

The eight official labelled `MachineLearningCSV` files (2,827,876 flows, 78
numeric predictor columns) were downloaded and used as ground truth. Attack
labels were folded into 8 families (BENIGN, DoS, PortScan, BruteForce,
WebAttack, Bot, Infiltration, Heartbleed). 80/20 stratified split.

| Classifier | Accuracy | Macro-F1 |
|---|---|---|
| Decision Tree | 0.9988 | 0.9414 |
| Random Forest (100) | 0.9988 | 0.9381 |
| XGBoost | **0.9992** | **0.9417** |
| MLP | 0.9955 | 0.7410 |

Full-dataset run (2.83 M flows); `raw/ml_invariance.json`.

Macro-F1 is reported alongside accuracy precisely because the rare classes
(Heartbleed n=11, Infiltration n=36) drag the balanced metric down — accuracy
alone would conceal this.

## 7. Java-vs-Rust cross-source invariance (real extracted flows)

Using the previously extracted Java and Rust CSVs for the two enterprise
captures, flows were matched on the canonical 5-tuple and compared
feature-by-feature.

| Capture | Matched flows | Mean exact-match frac. | Mean Pearson r | Proxy-task cross-source agreement |
|---|---|---|---|---|
| Friday-WorkingHours | 403,858 | 0.887 | 0.917 | 0.996 |
| Wednesday-workingHours | 247,196 | 0.873 | 0.903 | 0.976 |

A Decision Tree trained on Java features and one trained on Rust features agree
on 97.6–99.6% of held-out flows for a deterministic proxy target. Mean exact
numeric agreement is ~88%. **The earlier draft's "exact bitwise invariance,
ΔF1 = 0.0000" claim is not supported**; the real relationship is high but
imperfect concordance.

## 8. What could NOT be executed here, and why

| Claimed experiment | Status | Reason |
|---|---|---|
| AF_XDP 10 GbE line-rate | **not executed** | Requires a Linux kernel-bypass path and a physical 10 GbE NIC; host is Windows with no such code. |
| 128-core / 256-thread scaling | **not executed** | Host has 16 logical cores. The real sweep is 1→16. |
| Energy (kJ) measurement | **not executed** | No power instrumentation on this host. |
| `perf stat` IPC / L1-miss counters | **not executed** | Linux `perf` unavailable on Windows. |
| Java CICFlowMeter re-run | **not executed** | Maven is absent and the Java JAR could not be rebuilt; the Java CSVs used in §7 are from the earlier W4/W5 run, not a fresh measurement. |
| Python Scapy comparison | **not executed** | Not re-run in this revision; earlier legacy numbers remain legacy. |
| `--strict-rfc793` / `--legacy-parity` modes | **removed** | These flags do not exist in the implementation; the real flag is `--compat`. |

## 9. Reproducing

```
# build
cargo build --release --no-default-features

# throughput / latency / RSS
python paper-20-Oct/experiments/scripts/run_real_experiments.py \
    --stages throughput --include-big --reps 3

# multi-core scaling
python paper-20-Oct/experiments/scripts/run_real_experiments.py \
    --stages scaling --scale-packets 2000000 --scale-flows 40000 \
    --scale-max-workers 16 --scale-reps 5

# hash ablation
python paper-20-Oct/experiments/scripts/run_real_experiments.py --stages hash

# machine learning (official labels)
python paper-20-Oct/experiments/scripts/run_ml_experiment.py

# Java-vs-Rust cross-source
python paper-20-Oct/experiments/scripts/run_cross_source.py

# feature verification (moments, Chan merge, ICMP, --compat)
python paper-20-Oct/experiments/scripts/run_feature_experiments.py \
    --stages moments,chan,icmp,compat --reps 3

# figures
python paper-20-Oct/experiments/scripts/make_figures.py
```

Raw JSON/CSV artefacts live under `experiments/raw/`; the official labelled
CIC-IDS2017 CSVs are under `experiments/labeled/`.
