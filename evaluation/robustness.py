"""RQ5 (malformed input) and RQ6 (state exhaustion), plus the allocation probe and the
equivalence check of the hardened revision.

RQ5: an in-process mutation fuzzer (examples/fuzz_harness.rs) and a corpus of 480
corrupted captures run through every engine, each outcome classified as completed,
rejected, unsupported, crash or hang. RQ6: five generated attack captures run through
every engine with peak RSS sampled every 50 ms.
"""
from __future__ import annotations

import collections
import csv
import json
import math
import re
import shutil
import statistics
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psutil

from common import (OUT, REPO, RUST_BIN, RUST_HEAD, driver_cmd, java_cmd, require, run_with_series,
                    rust_cmd)
from datasets import ATTACK_DIR, CORPUS_DIR, SEED_DIR

RQ5 = OUT / "rq5"
RQ6 = OUT / "rq6"

csv.field_size_limit(1 << 30)

# --- from experiments/20261211_robustness/run_robustness.py ---
CORPUS_TIMEOUT_S = 120

MEM_FLAG_MIB = 1024

NTSTATUS_CRASH = {0xC0000005: "access violation", 0xC00000FD: "stack overflow",
                  0xC0000374: "heap corruption", 0xC0000409: "fail-fast/abort",
                  0xC000001D: "illegal instruction", 0xC0000094: "integer divide by zero"}

TRACE = re.compile(r"Traceback \(most recent call last\)|Exception in thread|panicked at|"
                   r"^\s+at [\w$.]+\(.*\)$|^[\w.$]+(Exception|Error)(: |$)", re.M)

def classify(engine: str, r: dict) -> str:
    text = r["stdout"] + "\n" + r["stderr"]
    rc = r["rc"] if r["rc"] is not None else 0
    code = rc & 0xFFFFFFFF
    if r["timed_out"]:
        return "hang"
    if "A fatal error has been detected by the Java Runtime" in text:
        return "native"
    if engine.startswith("rust") and "panicked at" in text:
        return "exception"
    if code in NTSTATUS_CRASH:
        return "native"
    if TRACE.search(text):
        return "exception"
    if rc != 0:
        return "rejected"
    # Java Cmd exits 0 even when it gives up; a finished run prints "is done".
    if engine == "java" and "is done" not in text:
        return "rejected"
    return "completed"

def invalid_rows(engine: str, path: Path) -> tuple[int, int]:
    if not path.exists():
        return 0, 0
    if engine in ("java", "rust", "rust_patched"):
        neg_cols, rate_cols = ["Flow Duration", "Flow IAT Min"], ["Flow Bytes/s", "Flow Packets/s"]
    elif engine == "python":
        neg_cols, rate_cols = ["flow_duration", "flow_iat_min"], ["flow_byts_s", "flow_pkts_s"]
    else:
        neg_cols, rate_cols = ["bidirectional_duration_ms", "bidirectional_min_piat_ms"], []
    rows = bad = 0
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows += 1
            broken = False
            for c in neg_cols:
                v = (row.get(c) or "").strip()
                try:
                    if v and float(v) < 0:
                        broken = True
                except ValueError:
                    pass
            for c in rate_cols:
                v = (row.get(c) or "").strip()
                try:
                    if v and not math.isfinite(float(v)):
                        broken = True
                except ValueError:
                    broken = True
            bad += broken
    return rows, bad

# --- from experiments/20261211_robustness/analyze_robustness.py ---
FORMAT_ERRORS = ("Scapy_Exception", "ValueError")

CORPUS_CLASSES = ["truncated_file", "short_caplen", "caplen_lie", "header_fields", "random_bytes", "timestamps",
           "file_header", "pcapng_blocks"]

def final(r: dict) -> tuple[str, str]:
    d = r.get("detail") or ""
    if r["outcome"] == "hang":
        return "hang", ""
    if r["outcome"] == "native":
        return "crash", f"native rc=0x{(r['rc'] or 0) & 0xFFFFFFFF:08X}"
    if "panicked at" in d:
        m = re.search(r"panicked at ([^\n]+)", d)
        return "crash", "panic " + (m.group(1)[:80] if m else "")
    if r["engine"] == "java" and "Please select pcap file" in d:
        return "unsupported", "pcapng not accepted"
    if r["outcome"] == "exception":
        types = re.findall(r"^([\w.$]+(?:Exception|Error))(?::|$)", d, re.M)
        t = types[-1] if types else "exception"
        # NFStream reports unreadable files with a ValueError naming the format problem;
        # any other ValueError (e.g. Python cicflowmeter's "min() arg is an empty
        # sequence") is an internal error, i.e. a crash.
        msg = d.strip().splitlines()[-1] if d.strip() else ""
        deliberate = t.endswith("Scapy_Exception") or (
            t.endswith("ValueError") and re.search(r"file format|block size|pcap|source|savefile|linktype", msg, re.I))
        if deliberate:
            return "rejected", t.split(".")[-1]
        return "crash", t
    if r["outcome"] == "rejected":
        return "rejected", (d.strip().splitlines() or [""])[-1][:80]
    return "completed", ""

# --- from experiments/20261211_robustness/plot_dos.py ---
SERIES = [
    ("rust", "Rust-CICFlow", "#2a78d6", "-"),
    ("rust_cap", "Rust-CICFlow, cap 500k", "#eb6834", (0, (6, 2))),
    ("java", "Java CICFlowMeter", "#1baf7a", (0, (2, 1.5))),
    ("python", "Python cicflowmeter", "#eda100", (0, (6, 1.5, 1.5, 1.5))),
    ("nfstream", "NFStream", "#e87ba4", (0, (1, 1))),
]

INK, MUTED, GRID = "#1f1f1e", "#6b6a64", "#e4e3de"

# ---------------------------------------------------------------------------
# RQ5: corrupted captures through every engine
# ---------------------------------------------------------------------------
CORPUS_ENGINES = ["java", "python", "nfstream", "rust"]


def _engine_command(engine: str, src: Path, work: Path, extra=()) -> tuple[list[str], Path]:
    """Engine command and the CSV it writes. `rust_head` is the build before hardening."""
    if engine == "java":
        return java_cmd(src, work), work / f"{src.name}_Flow.csv"
    if engine.startswith("rust"):
        binary = RUST_BIN
        if engine == "rust_head":
            binary = require(RUST_HEAD or Path("RCF_RUST_HEAD"), "set RCF_RUST_HEAD to the pre-hardening binary")
        return rust_cmd(binary, src, work, *extra), work / f"{src.name}_Flow.csv"
    out = work / "flows.csv"
    return driver_cmd("cicflowmeter" if engine == "python" else "nfstream", src, out), out


def _run_logged(cmd, cwd: Path, timeout: float) -> dict:
    """Run with logs in cwd and tree-RSS sampling every 20 ms (corpus runs)."""
    t0 = time.perf_counter()
    peak = 0
    with open(cwd / "stdout.log", "wb") as so, open(cwd / "stderr.log", "wb") as se:
        p = subprocess.Popen(cmd, cwd=str(cwd), stdout=so, stderr=se,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        proc = psutil.Process(p.pid)
        timed_out = False
        while p.poll() is None:
            try:
                peak = max(peak, proc.memory_info().rss + sum(c.memory_info().rss for c in proc.children(True)))
            except psutil.Error:
                pass
            if time.perf_counter() - t0 > timeout:
                timed_out = True
                for c in proc.children(True):
                    c.kill()
                p.kill()
                p.wait()
                break
            time.sleep(0.02)
    out = (cwd / "stdout.log").read_text("utf-8", "replace")
    err = (cwd / "stderr.log").read_text("utf-8", "replace")
    return {"rc": p.returncode, "elapsed_s": time.perf_counter() - t0, "peak_rss_mib": peak / 2**20,
            "timed_out": timed_out, "stdout": out[-4000:], "stderr": err[-4000:]}


def _corpus_job(engine: str, src: Path, out_dir: Path) -> dict:
    work = out_dir / "work" / engine / src.stem
    work.mkdir(parents=True, exist_ok=True)
    cmd, out_csv = _engine_command(engine, src, work)
    r = _run_logged(cmd, work, CORPUS_TIMEOUT_S)
    classify_engine = "rust" if engine.startswith("rust") else engine
    rows, bad = invalid_rows(classify_engine, out_csv)
    swallowed = None
    if engine == "python":
        m = re.search(r'"swallowed_exceptions": (\d+)', r["stdout"])
        swallowed = int(m.group(1)) if m else None
    outcome = classify(classify_engine, r)
    rec = {"engine": engine, "file": src.name, "class": src.stem.rsplit("_", 1)[0], "outcome": outcome,
           "rc": r["rc"], "elapsed_s": round(r["elapsed_s"], 3), "peak_rss_mib": round(r["peak_rss_mib"], 1),
           "memory_flag": r["peak_rss_mib"] > MEM_FLAG_MIB, "rows": rows, "invalid_rows": bad,
           "swallowed_exceptions": swallowed}
    if outcome in ("exception", "native", "rejected", "hang"):
        rec["detail"] = (r["stderr"] or r["stdout"])[-1500:]
    if outcome == "completed" and not bad:  # keep the disk footprint small
        for p in work.glob("*.csv"):
            p.unlink()
    return rec


def run_corpus(corpus: Path = CORPUS_DIR, engines=None, workers: int = 4, tag: str = "corpus") -> Path:
    """Every engine on every corrupted capture (resumable); results in rq5/<tag>/results.jsonl."""
    engines = engines or CORPUS_ENGINES
    out_dir = RQ5 / tag
    out_dir.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in Path(corpus).iterdir() if p.suffix in (".pcap", ".pcapng"))
    results = out_dir / "results.jsonl"
    done = set()
    if results.exists():
        done = {(r["engine"], r["file"]) for r in map(json.loads, results.read_text().splitlines())}
    jobs = [(e, f) for f in files for e in engines if (e, f.name) not in done]
    print(f"{len(files)} files x {len(engines)} engines; {len(jobs)} runs to do", flush=True)
    with ThreadPoolExecutor(workers) as ex, open(results, "a") as sink:
        for i, rec in enumerate(ex.map(lambda j: _corpus_job(j[0], j[1], out_dir), jobs), 1):
            sink.write(json.dumps(rec) + "\n")
            sink.flush()
            if i % 50 == 0:
                print(f"  {i}/{len(jobs)}", flush=True)
    return results


def analyze_corpus(paths) -> str:
    """Per engine and defect class: completed/rejected/unsupported/crash/hang, memory
    amplification (> 1 GiB) and invalid output rows."""
    rows = []
    for path in paths:
        rows += [json.loads(l) for l in open(path)]
    by = collections.defaultdict(collections.Counter)
    amp, amp_max = collections.Counter(), collections.defaultdict(float)
    crash_kinds, invalid = collections.defaultdict(collections.Counter), collections.Counter()
    for r in rows:
        cat, why = final(r)
        by[(r["engine"], r["class"])][cat] += 1
        by[(r["engine"], "ALL")][cat] += 1
        if r["peak_rss_mib"] > 1024:
            amp[r["engine"]] += 1
            amp_max[r["engine"]] = max(amp_max[r["engine"]], r["peak_rss_mib"])
        if cat == "crash":
            crash_kinds[r["engine"]][why] += 1
        if r.get("invalid_rows"):
            invalid[r["engine"]] += 1
    order = ["java", "python", "nfstream", "rust_head", "rust", "rust_patched"]
    engines = [e for e in order if (e, "ALL") in by] + sorted({e for e, _ in by} - set(order))
    cats = ["completed", "rejected", "unsupported", "crash", "hang"]
    lines = ["| Class | " + " | ".join(engines) + " |", "|---|" + "---|" * len(engines)]
    for c in CORPUS_CLASSES + ["ALL"]:
        lines.append(f"| {c} | " + " | ".join("/".join(str(by[(e, c)][x]) for x in cats) for e in engines) + " |")
    lines += ["", "cells: completed/rejected/unsupported/crash/hang", ""]
    for e in engines:
        lines.append(f"{e}: inputs with peak RSS > 1 GiB: {amp[e]} (max {amp_max[e]:.0f} MiB); "
                     f"files with invalid output rows: {invalid[e]}")
        lines += [f"    crash x{n}: {why}" for why, n in crash_kinds[e].most_common()]
    text = "\n".join(lines)
    print(text)
    return text


def fuzz(mode: str = "file", seconds: int = 1800, threads: int = 14, seeds: Path = SEED_DIR) -> Path:
    """In-process mutation fuzzer (examples/fuzz_harness.rs, `fuzz` profile: unwinding
    panics, overflow checks). Paper: file 30 min + frame 10 min on 14 threads."""
    subprocess.run(["cargo", "build", "--profile", "fuzz", "--no-default-features", "--example",
                    "fuzz_harness"], cwd=REPO, check=True)
    harness = REPO / "target" / "fuzz" / "examples" / ("fuzz_harness" + RUST_BIN.suffix)
    out = RQ5 / f"fuzz_{mode}"
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "summary.txt", "w") as so, open(out / "progress.log", "w") as se:
        subprocess.run([str(harness), mode, str(require(seeds, "run `evaluate.py rq5 --prepare`")),
                        str(seconds), str(threads), str(out / "findings")], stdout=so, stderr=se, check=True)
    print((out / "summary.txt").read_text())
    return out


def replay_findings(findings: Path, binaries: dict[str, Path]) -> str:
    """Replay fuzzer reproducers through release binaries: exit code, peak RSS, last message."""
    out = RQ5 / "replay"
    out.mkdir(parents=True, exist_ok=True)
    lines = ["| finding | " + " | ".join(binaries) + " |", "|---|" + "---|" * len(binaries)]
    for f in sorted(Path(findings).glob("*.bin")):
        src = out / (f.stem + (".pcapng" if f.read_bytes()[:4] == b"\x0a\x0d\x0d\x0a" else ".pcap"))
        src.write_bytes(f.read_bytes())
        cells = []
        for label, binary in binaries.items():
            work = out / label
            work.mkdir(exist_ok=True)
            p = subprocess.Popen([str(binary), "-r", str(src), "-o", str(work), "--threads", "1", "-q"],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            proc, peak = psutil.Process(p.pid), 0
            while p.poll() is None:
                try:
                    peak = max(peak, proc.memory_info().rss)
                except psutil.Error:
                    pass
                time.sleep(0.002)
            _, err = p.communicate()
            last = (err.decode("utf-8", "replace").strip().splitlines() or ["ok"])[-1][:90]
            cells.append(f"rc=0x{p.returncode & 0xFFFFFFFF:08X}, {peak / 2**20:.0f} MiB, {last}")
        lines.append(f"| {f.stem} | " + " | ".join(cells) + " |")
    text = "\n".join(lines)
    (out / "replay_findings.md").write_text(text + "\n", encoding="utf-8")
    print(text)
    return text


def check_equivalence(head: Path, captures: dict[str, Path], compat_reference: dict[str, Path]) -> None:
    """Hardened vs predecessors on intact captures: --compat must equal the measured build's
    output; the default mode must keep the record population (only records with
    out-of-order packets change)."""
    import pandas as pd

    def load(p: Path):
        d = pd.read_csv(p, dtype=str)
        return d.sort_values(list(d.columns)).reset_index(drop=True)

    def run(binary: Path, pcap: Path, out: Path, compat: bool) -> Path:
        out.mkdir(parents=True, exist_ok=True)
        cmd = [str(binary), "-r", str(pcap), "-o", str(out), "--threads", "1", "-q"] + (["--compat"] if compat else [])
        subprocess.run(cmd, check=True, capture_output=True)
        return out / f"{pcap.name}_Flow.csv"

    work = RQ5 / "equivalence"
    for name, pcap in captures.items():
        c_new = load(run(RUST_BIN, pcap, work / f"{name}_compat_hard", True))
        c_old = load(compat_reference[name])
        print(f"{name} --compat: hardened {len(c_new):,} rows vs reference {len(c_old):,}; "
              f"identical={c_new.equals(c_old)}")
        d_new = load(run(RUST_BIN, pcap, work / f"{name}_default_hard", False))
        d_old = load(run(head, pcap, work / f"{name}_default_head", False))
        print(f"{name} default: hardened {len(d_new):,} rows vs HEAD {len(d_old):,}")
        if len(d_new) == len(d_old):
            diff = (d_new != d_old).any(axis=1)
            print(f"  rows with any difference: {int(diff.sum()):,} ({diff.mean() * 100:.3f} %)")
        for label, d in (("HEAD", d_old), ("hardened", d_new)):
            neg = {c: int((pd.to_numeric(d[c]) < 0).sum())
                   for c in ["Flow Duration", "Flow IAT Min", "Fwd IAT Min", "Bwd IAT Min"]}
            print(f"  negative values ({label}): {neg}")


def alloc_probe(pcaps: list[Path], max_packets: int = 3_000_000) -> Path:
    """Counting-allocator probe (examples/alloc_probe.rs): allocations and bytes per packet,
    live heap per active flow, and live heap over one long flow."""
    out = OUT / "alloc"
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(["cargo", "build", "--release", "--no-default-features", "--example", "alloc_probe"],
                   cwd=REPO, check=True)
    probe = REPO / "target" / "release" / "examples" / ("alloc_probe" + RUST_BIN.suffix)
    for pcap in pcaps:
        r = subprocess.run([str(probe), str(pcap), str(max_packets)], capture_output=True, text=True, check=True)
        (out / f"{Path(pcap).stem}.txt").write_text(r.stdout, encoding="utf-8")
        print(f"== {Path(pcap).name}\n{r.stdout}")
    return out


def unsafe_audit() -> str:
    """Lines containing `unsafe` in the crate and in each dependency of the offline build."""
    import os
    crate = sum(1 for f in (REPO / "src").rglob("*.rs") for line in f.read_text(encoding="utf-8").splitlines()
                if re.search(r"\bunsafe\b", line) and "forbid(unsafe_code)" not in line
                and not line.strip().startswith("//"))
    tree = subprocess.run(["cargo", "tree", "--no-default-features", "-e", "normal", "--prefix", "none"],
                          cwd=REPO, capture_output=True, text=True, check=True).stdout
    deps = sorted({tuple(l.replace(" (*)", "").replace(" (proc-macro)", "").split()[:2])
                   for l in tree.splitlines() if l.strip()})
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry" / "src"
    regs = list(home.glob("*")) if home.exists() else []
    counts = []
    for name, ver in deps:
        if name == "cicflowmeter":
            continue
        d = next((r / f"{name}-{ver.lstrip('v')}" for r in regs if (r / f"{name}-{ver.lstrip('v')}").exists()), None)
        if d is None:
            continue
        n = sum(1 for f in (d / "src").rglob("*.rs") for line in f.read_text(encoding="utf-8", errors="replace").splitlines()
                if re.search(r"\bunsafe\b", line) and not re.match(r"\s*(//|\*)", line))
        counts.append((n, name, ver))
    counts.sort(reverse=True)
    text = (f"crate: {crate} lines with `unsafe` (#![forbid(unsafe_code)] in lib.rs and main.rs)\n"
            f"dependencies: {sum(c for c, _, _ in counts)} lines in {len(counts)} crates; "
            f"{sum(1 for c, _, _ in counts if c == 0)} crates have none\n" +
            "\n".join(f"{c:>7} {n} {v}" for c, n, v in counts))
    (OUT / "unsafe_audit.txt").parent.mkdir(parents=True, exist_ok=True)
    (OUT / "unsafe_audit.txt").write_text(text + "\n", encoding="utf-8")
    print(text.splitlines()[0] + "\n" + text.splitlines()[1])
    return text


# ---------------------------------------------------------------------------
# RQ6: state exhaustion
# ---------------------------------------------------------------------------
DOS_TIMEOUT_S = 900
DOS_REPS = 3
DOS_SCENARIOS = ["syn_burst", "syn_sustained", "port_scan", "elephant_mice", "elephant"]
DOS_ENGINES = ["rust", "rust_cap", "rust_head", "nfstream", "java", "python"]


def _count_rows(path: Path) -> int | None:
    if not path.exists():
        return None
    n = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 24), b""):
            n += chunk.count(b"\n")
    return max(n - 1, 0)


def run_dos(attack: Path = ATTACK_DIR, scenarios=None, engines=None) -> Path:
    """Every engine on every attack capture; Python once (15-minute budget), others three times.
    rust_cap = hardened engine with --max-flows 500000; rust_head needs RCF_RUST_HEAD."""
    scenarios = scenarios or DOS_SCENARIOS
    engines = engines or [e for e in DOS_ENGINES if e != "rust_head" or RUST_HEAD]
    RQ6.mkdir(parents=True, exist_ok=True)
    results = RQ6 / "results.jsonl"
    for sc in scenarios:
        src = require(Path(attack) / f"{sc}.pcap", "run `evaluate.py rq6 --prepare`")
        for engine in engines:
            for rep in range(1, (1 if engine == "python" else DOS_REPS) + 1):
                work = RQ6 / "work" / sc / engine
                if work.exists():
                    shutil.rmtree(work)
                extra = ("-q", "--max-flows", "500000") if engine == "rust_cap" else ("-q",)
                cmd, out_csv = _engine_command("rust" if engine == "rust_cap" else engine, src, work, extra)
                r = run_with_series(cmd, work, DOS_TIMEOUT_S)
                r.update({"engine": engine, "scenario": sc, "rep": rep, "rows": _count_rows(out_csv),
                          "oom": "OutOfMemoryError" in r["stderr"] + r["stdout"],
                          "stderr_tail": r["stderr"][-600:]})
                r.pop("stdout"), r.pop("stderr")
                for f in work.glob("*.csv"):
                    f.unlink()
                with open(results, "a") as f:
                    f.write(json.dumps(r) + "\n")
                print(f"{sc:14s} {engine:9s} rep{rep} {r['elapsed_s']:8.1f}s {r['peak_rss_mib']:9.1f} MiB "
                      f"rows={r['rows']} rc={r['rc']} timeout={r['timed_out']} oom={r['oom']}", flush=True)
    return results


def summarize_dos(path: Path = RQ6 / "results.jsonl") -> str:
    """Median peak RSS, wall time and records per (scenario, engine)."""
    runs = collections.defaultdict(list)
    for line in open(path):
        r = json.loads(line)
        runs[(r["scenario"], r["engine"])].append(r)
    lines = ["| scenario | engine | n | peak RSS MiB (median) | time s (median) | rows | notes |",
             "|---|---|---|---|---|---|---|"]
    for sc in DOS_SCENARIOS:
        for e in ["java", "python", "nfstream", "rust_head", "rust", "rust_cap"]:
            rs = runs.get((sc, e))
            if not rs:
                continue
            mem = statistics.median(r["peak_rss_mib"] for r in rs)
            t = statistics.median(r["elapsed_s"] for r in rs)
            rows = sorted({r["rows"] for r in rs}, key=lambda x: (x is None, x))
            notes = []
            if any(r["timed_out"] for r in rs):
                notes.append("stopped at budget")
            if any(r["oom"] for r in rs):
                notes.append("OutOfMemoryError")
            if any((r["rc"] or 0) != 0 and not r["timed_out"] for r in rs):
                notes.append("rc=" + ",".join(str(r["rc"]) for r in rs))
            lines.append(f"| {sc} | {e} | {len(rs)} | {mem:,.0f} | {t:,.1f} | {rows} | {'; '.join(notes)} |")
    text = "\n".join(lines)
    print(text)
    return text


def plot_dos(path: Path, scenario: str, out: Path) -> Path:
    """Resident memory over time on one attack workload, one line per engine."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    runs = {}
    for line in open(path):
        r = json.loads(line)
        if r["scenario"] == scenario and r["engine"] not in runs:
            runs[r["engine"]] = r
    plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.edgecolor": MUTED,
                         "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED})
    fig, ax = plt.subplots(figsize=(3.4, 2.6))
    xmax = 0
    for key, label, color, dash in SERIES:
        r = runs.get(key)
        if not r or not r["series"]:
            continue
        t = [p[0] for p in r["series"]]
        m = [p[1] / 1024 for p in r["series"]]
        xmax = max(xmax, t[-1])
        # Peak and outcome go in the legend: end-of-run values show memory being released at exit.
        end = ", stopped at 15 min" if r["timed_out"] else (", out of memory" if r["oom"] else "")
        ax.plot(t, m, color=color, linestyle=dash, linewidth=1.4,
                label=f"{label}: peak {r['peak_rss_mib'] / 1024:.1f} GiB{end}", solid_capstyle="round")
    ax.set_xscale("symlog", linthresh=10)
    ax.set_xlim(0, xmax * 1.15)
    ax.set_xlabel("Wall-clock time (s)")
    ax.set_ylabel("Resident memory (GiB)")
    ax.grid(True, color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.set_ylim(0, 7.2)
    ax.legend(frameon=False, fontsize=6, loc="upper left", handlelength=2.6)
    fig.tight_layout(pad=0.3)
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out)
    print(f"wrote {out}")
    return out
