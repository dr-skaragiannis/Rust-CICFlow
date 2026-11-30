#!/usr/bin/env python3
"""Derive the server-campaign tables from the raw files of run_server_campaign.sh.

Every value written here is computed from a raw tool output in the campaign
folder; nothing is entered by hand. Re-running this script on an archived
campaign must reproduce results/*.csv and results/summary.md exactly.

Usage: summarize_server_campaign.py <campaign_dir>
"""
from __future__ import annotations

import csv
import re
import statistics
import sys
from pathlib import Path


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def wall_seconds(time_v: str) -> float | None:
    m = re.search(r"Elapsed \(wall clock\) time \(h:mm:ss or m:ss\): (\S+)", time_v)
    if not m:
        return None
    parts = [float(p) for p in m.group(1).split(":")]
    seconds = 0.0
    for p in parts:
        seconds = seconds * 60 + p
    return seconds


def peak_rss_mib(time_v: str) -> float | None:
    m = re.search(r"Maximum resident set size \(kbytes\): (\d+)", time_v)
    return int(m.group(1)) / 1024 if m else None


def count_csv_rows(path: Path) -> int:
    # Counts records, not text lines (Python cicflowmeter writes \r\r\n).
    with path.open(newline="", encoding="utf-8", errors="replace") as f:
        return max(sum(1 for _ in csv.reader(f)) - 1, 0)


def flows_reported(engine: str, run: Path) -> int | None:
    out, err = read(run / "stdout.txt"), read(run / "stderr.txt")
    if engine == "rust":
        m = re.search(r"CICFLOW_SUMMARY .*?flows=(\d+)", err)
    elif engine == "java":
        m = re.search(r"total (\d+) flows", out + err)
    elif engine == "nfstream":
        m = re.search(r"^flows=(\d+)", err, re.M)
    else:
        csv_path = run / "out" / "flows.csv"
        return count_csv_rows(csv_path) if csv_path.exists() else None
    return int(m.group(1)) if m else None


def gc_pauses_ms(gc_log: str) -> list[float]:
    return [float(x) for x in re.findall(r"Pause .*? (\d+\.\d+)ms", gc_log)]


def packets_per_capture(campaign: Path) -> dict[str, int]:
    """Packet counts from capinfos, falling back to Rust's own total."""
    counts: dict[str, int] = {}
    current = None
    for line in read(campaign / "inputs" / "capinfos.txt").splitlines():
        if line.startswith("File name:"):
            current = Path(line.split(":", 1)[1].strip()).stem
        m = re.match(r"Number of packets:\s+([\d\s,]+)", line)
        if m and current:
            counts[current] = int(re.sub(r"\D", "", m.group(1)))
    for run in sorted((campaign / "runs" / "rust").glob("*/rep1")):
        m = re.search(r"CICFLOW_SUMMARY packets=(\d+)", read(run / "stderr.txt"))
        if m:
            counts.setdefault(run.parent.name, int(m.group(1)))
    return counts


def sd(values: list[float]) -> float:
    return statistics.stdev(values) if len(values) > 1 else 0.0


def main() -> int:
    campaign = Path(sys.argv[1])
    results = campaign / "results"
    results.mkdir(exist_ok=True)
    packets = packets_per_capture(campaign)

    # End-to-end runs ---------------------------------------------------------
    per_run, summary = [], []
    for engine_dir in sorted((campaign / "runs").glob("*")):
        for cap_dir in sorted(engine_dir.glob("*")):
            rows = []
            for run in sorted(cap_dir.glob("rep*"), key=lambda p: int(p.name[3:])):
                tv = read(run / "time_v.txt")
                gc = gc_pauses_ms(read(run / "gc.log"))
                row = {
                    "engine": engine_dir.name, "capture": cap_dir.name, "rep": run.name[3:],
                    "exit_code": read(run / "exit_code.txt").strip(),
                    "wall_s": wall_seconds(tv), "peak_rss_mib": peak_rss_mib(tv),
                    "flows": flows_reported(engine_dir.name, run),
                    "gc_pauses": len(gc) if gc else "", "gc_max_ms": max(gc) if gc else "",
                    "gc_total_ms": round(sum(gc), 3) if gc else "",
                }
                rows.append(row)
            per_run += rows
            ok = [r for r in rows if r["exit_code"] == "0" and r["wall_s"]]
            if not ok:
                summary.append({"engine": engine_dir.name, "capture": cap_dir.name, "runs": len(rows),
                                "ok_runs": 0, "status": "; ".join(f"rep{r['rep']}:exit {r['exit_code']}" for r in rows)})
                continue
            walls = [r["wall_s"] for r in ok]
            n_pkt = packets.get(cap_dir.name)
            summary.append({
                "engine": engine_dir.name, "capture": cap_dir.name, "runs": len(rows), "ok_runs": len(ok),
                "status": "ok" if len(ok) == len(rows) else "partial",
                "packets": n_pkt, "wall_median_s": statistics.median(walls), "wall_mean_s": statistics.mean(walls),
                "wall_sd_s": sd(walls), "wall_min_s": min(walls), "wall_max_s": max(walls),
                "pps_at_median": n_pkt / statistics.median(walls) if n_pkt else "",
                "pps_per_run_sd": sd([n_pkt / w for w in walls]) if n_pkt else "",
                "peak_rss_mib_max": max(r["peak_rss_mib"] for r in ok),
                "flows_rep1": ok[0]["flows"],
            })
    write_csv(results / "runs_per_rep.csv", per_run)
    write_csv(results / "runs_summary.csv", summary)

    # Latency ------------------------------------------------------------------
    lat = []
    for run in sorted((campaign / "latency").glob("*/rep*")):
        m = re.search(r"CICFLOW_SUMMARY (.*)", read(run / "stderr.txt"))
        if m:
            fields = dict(kv.split("=") for kv in m.group(1).split())
            lat.append({"capture": run.parent.name, "rep": run.name[3:], **fields})
    write_csv(results / "latency_rust.csv", lat)

    # perf stat ----------------------------------------------------------------
    perf = []
    for f in sorted((campaign / "perf").glob("rep*/perf_*.txt")):
        row = {"engine": f.stem.split("_", 1)[1], "rep": f.parent.name[3:]}
        for value, event in re.findall(r"^\s*([\d,]+)\s+([\w-]+)", read(f), re.M):
            row[event] = int(value.replace(",", ""))
        if row.get("cycles") and row.get("instructions"):
            row["ipc"] = row["instructions"] / row["cycles"]
        if row.get("L1-dcache-loads") and row.get("L1-dcache-load-misses"):
            row["l1d_miss_rate"] = row["L1-dcache-load-misses"] / row["L1-dcache-loads"]
        perf.append(row)
    write_csv(results / "perf_stat.csv", perf)

    # Sharded sweep --------------------------------------------------------------
    sweep = []
    for f in sorted((campaign / "sharded").glob("sweep_*.csv")):
        backend = f.stem.split("_", 1)[1]
        by_workers: dict[int, list[float]] = {}
        for r in csv.DictReader(f.open(encoding="utf-8")):
            by_workers.setdefault(int(r["workers"]), []).append(float(r["throughput_pps"]))
        base = statistics.median(by_workers.get(1, [float("nan")]))
        for w, vals in sorted(by_workers.items()):
            med = statistics.median(vals)
            sweep.append({"hash_backend": backend, "workers": w, "reps": len(vals),
                          "pps_median": med, "pps_min": min(vals), "pps_max": max(vals),
                          "speedup_vs_1": med / base, "efficiency": med / base / w})
    write_csv(results / "sharded_sweep.csv", sweep)

    # End-to-end hash ablation -----------------------------------------------------
    ablation = []
    for hb_dir in sorted((campaign / "hash_ablation").glob("*")):
        walls = [wall_seconds(read(r / "time_v.txt")) for r in sorted(hb_dir.glob("rep*"))]
        hashes = {read(r / "sorted_rows_sha256.txt").strip() for r in hb_dir.glob("rep*")}
        walls = [w for w in walls if w]
        ablation.append({"hash_backend": hb_dir.name, "runs": len(walls),
                         "wall_median_s": statistics.median(walls) if walls else "",
                         "distinct_sorted_output_hashes": len(hashes)})
    write_csv(results / "hash_ablation.csv", ablation)

    (results / "summary.md").write_text(
        "# Server campaign results (derived)\n\n"
        f"Campaign folder: `{campaign.name}`\n\n"
        "All tables in this folder are produced by `summarize_server_campaign.py` from the raw files.\n"
        "See `runs_summary.csv`, `runs_per_rep.csv`, `latency_rust.csv`, `perf_stat.csv`,\n"
        "`sharded_sweep.csv` and `hash_ablation.csv`.\n", encoding="utf-8")
    return 0


def write_csv(path: Path, rows: list[dict]) -> None:
    fields: list[str] = []
    for r in rows:
        fields += [k for k in r if k not in fields]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    raise SystemExit(main())
