# Experiment results

Measured data behind every number of the paper, all recorded on one laptop (ASUS ROG Zephyrus G14,
AMD Ryzen 7 6800HS, 40 GB, Windows 11 Pro). No server or cloud measurements are included or cited.
Summary tables and figures: [Results](../README.md#results) in the main README. Each folder can be re-analysed with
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
