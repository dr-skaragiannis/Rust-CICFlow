# Default-mode feature fixes (commit 4035150)

Old binary: `target/release/cicflowmeter.exe` (the paper's measured build, commit fdc55d7).
New binary: built from commit 4035150 with
`cargo build --release --locked --no-default-features --target-dir target/verify`.

- `old_vs_new_all_workloads.log`: record counts and sorted-row SHA-256 for every workload of
  Table 4, both modes. `--compat` is identical (SAME) on all seven workloads.
- `fix_effects.txt`: share of records with positive Active Mean, Bwd Init Win changes, and the
  Python-vs-Rust parity on real_traffic.pcap (23 -> 27 discrepant features).
- `ab_timing.log`: three interleaved old/new runs per full capture (default mode).
- `small_workload_csv/`: outputs for the three small workloads. Full-capture CSVs are not kept;
  their sorted-row hashes are in the log.
- Scripts: `rerun_fixes.sh`, `ab_timing.sh`, `fix_effects.py`, `parity_py.py` (run from the repo root).
