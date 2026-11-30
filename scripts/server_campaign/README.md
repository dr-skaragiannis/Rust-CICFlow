# Server-scale measurement campaign

Runs every server-side measurement the paper can report and keeps the raw output
of each tool, so each reported number can be traced to a file.

## Before running

1. Commit the code to be measured (the script refuses a dirty tree unless `ALLOW_DIRTY=1`,
   and then archives the diff). `Cargo.lock` must be committed: the build uses `--locked`.
2. Download the CIC-IDS2017 captures with `scripts/download_cicids2017.py`; the campaign
   checks them against the pinned SHA-256 values and stops on a mismatch.
3. Copy `tests/data/sample_traffic.pcap`, `real_traffic.pcap` and `benchmark_50k.pcap`
   into `PCAP_DIR`. The 500k-packet prefixes are cut automatically.
4. Install: Rust toolchain, JDK 11 + the CICFlowMeter JAR and jNetPcap, a Python venv with
   `cicflowmeter` and `nfstream`, GNU `time` (`/usr/bin/time`), and optionally `perf`,
   `capinfos` (Wireshark) and `numactl`.

## Run

```bash
PCAP_DIR=/data/pcaps JAVA_JAR=/opt/cic/CICFlowMeterV3-0.0.4-SNAPSHOT.jar \
JNETPCAP_DIR=/opt/cic/jnetpcap PYTHON=/opt/venv/bin/python \
scripts/server_campaign/run_server_campaign.sh
```

Use the same JAR and JVM heap flags as the workstation campaign (`-Xms256m -Xmx4g`,
G1) so the two campaigns are comparable. Run it inside `tmux`/`screen`; the full
captures take hours for Java and Python.

## What it records

| Folder | Contents |
|---|---|
| `env/` | git commit, status and diff; binary and `Cargo.lock` hashes; toolchain, JDK, Python and `pip freeze`; `lscpu`, `numactl`, kernel, CPU governor/boost/SMT, memory, disks |
| `inputs/` | SHA-256, size and `capinfos` packet count of every capture; check against the pinned hashes |
| `runs/<engine>/<capture>/repN/` | exact command, start/end time, exit code, GNU `time -v` (wall time, peak RSS), stdout/stderr, output CSV hashes, Java G1 `gc.log`, kernel log tail for Python |
| `latency/` | Rust `--latency-profile` summary lines (3 runs per full capture) |
| `perf/` | raw `perf stat` output for Rust and Java (3 runs) |
| `sharded/` | raw CSV of `sharded_bench` for 1..`MAX_WORKERS` workers, per hash back-end |
| `hash_ablation/` | end-to-end single-thread runs per hash back-end, with a hash of the sorted output rows |
| `results/` | tables derived by `summarize_server_campaign.py` from the raw files |
| `MANIFEST.sha256` | hash of every file; the campaign is also packed as `<folder>.tar.gz` with its own hash |

Engine order is rotated per repetition; one untimed read warms the page cache
before the timed runs. Rep-1 outputs are kept; later reps keep only their hashes.

## Using the results in the paper

Report only values from `results/`, or values recomputed from the raw files.
`summarize_server_campaign.py <campaign_dir>` can be re-run on the archive at any
time and must give the same tables. Publish the `.tar.gz` (or the folder) with the
Zenodo record.
