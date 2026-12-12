"""RQ1-RQ4: throughput, memory, latency, scaling and fidelity.

RQ1/RQ2 drive Java CICFlowMeter, the Python cicflowmeter package, NFStream and
Rust-CICFlow through their offline interfaces on identical captures (single-threaded,
rotating engine order per repetition), measuring wall time and peak tree RSS.
RQ3 runs the sharded in-memory benchmark and the hash back-ends. RQ4 pairs Java and
Rust records on the canonical five-tuple and start time and compares them feature by
feature.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import time
from pathlib import Path

import numpy as np
import pandas as pd

from common import (CIC_PCAP, JAVA_JAR, OUT, RUST_BIN, TEST_DATA, count_csv_rows,
                    driver_cmd, environment, java_cmd, require, run_measured, rust_cmd, write_json)
from datasets import PREFIX_DIR, count_pcap

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Output locations (RAW/FIG are module globals used by the figure/table functions).
RAW = OUT / "rq1-rq3"
FIG = OUT / "figures"

# Engines compared in the paper (Zeek, measured in an earlier exploratory run, is not part of it).
FIG_ENGINE_ORDER = ["java", "cicflowmeter", "nfstream", "rust"]

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["DejaVu Serif"],
    "font.size": 8.5,
    "axes.labelsize": 9,
    "axes.titlesize": 9.5,
    "xtick.labelsize": 7.6,
    "ytick.labelsize": 7.8,
    "legend.fontsize": 7.6,
    "axes.grid": True,
    "grid.alpha": 0.25,
    "grid.linestyle": "--",
    "grid.linewidth": 0.6,
    "axes.axisbelow": True,
    "figure.dpi": 150,
})

# ---------------------------------------------------------------------------
# RQ1/RQ2 workloads and protocol (from the cross-engine harness)
# ---------------------------------------------------------------------------
WORKLOADS = {
    "sample_43": {"path": TEST_DATA / "sample_traffic.pcap", "label": "CIC-IDS2017 Sample", "class": "small"},
    "real_402": {"path": TEST_DATA / "real_traffic.pcap", "label": "Real Mixed Capture", "class": "small"},
    "synthetic_50k": {"path": TEST_DATA / "benchmark_50k.pcap", "label": "Synthetic 50k Trace", "class": "small"},
    "friday_prefix": {"path": PREFIX_DIR / "Friday-WorkingHours_prefix500k.pcap",
                      "label": "Friday-WorkingHours (500k-pkt prefix)", "class": "prefix"},
    "wednesday_prefix": {"path": PREFIX_DIR / "Wednesday-workingHours_prefix500k.pcap",
                         "label": "Wednesday-WorkingHours (500k-pkt prefix)", "class": "prefix"},
    "friday": {"path": CIC_PCAP / "Friday-WorkingHours.pcap", "label": "Friday-WorkingHours", "class": "big"},
    "wednesday": {"path": CIC_PCAP / "Wednesday-workingHours.pcap", "label": "Wednesday-WorkingHours",
                  "class": "big"},
}
# Paper protocol: small captures 3 runs, prefixes 1 run, full captures 5 runs (Python 1).
REPS = {"small": 3, "prefix": 1, "big": 5}
# Per (engine, workload class) wall-clock budget in seconds; the Python engine gets 15 minutes
# on the full captures.
TIMEOUTS = {
    ("rust", "small"): 300, ("rust", "prefix"): 300, ("rust", "big"): 1200,
    ("java", "small"): 300, ("java", "prefix"): 900, ("java", "big"): 3600,
    ("nfstream", "small"): 600, ("nfstream", "prefix"): 900, ("nfstream", "big"): 1800,
    ("cicflowmeter", "small"): 900, ("cicflowmeter", "prefix"): 1800, ("cicflowmeter", "big"): 900,
}
ENGINE_ORDER = ["rust", "java", "nfstream", "cicflowmeter"]
ENGINE_NAME = {"rust": "rust_cicflow", "java": "java_cicflowmeter", "nfstream": "nfstream",
               "cicflowmeter": "python_cicflowmeter"}


def _fresh(out_dir: Path) -> Path:
    """Fresh output directory for every run (writers append, never overwrite)."""
    if out_dir.exists():
        shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir


def run_engine(engine: str, pcap: Path, out_dir: Path, timeout: int) -> dict:
    _fresh(out_dir)
    if engine == "rust":
        r = run_measured(rust_cmd(RUST_BIN, pcap, out_dir), timeout=timeout)
        flows = sum(count_csv_rows(f) for f in out_dir.rglob("*_Flow.csv"))
    elif engine == "java":
        r = run_measured(java_cmd(pcap, out_dir, out_dir / "gc.log"), timeout=timeout)
        flows = sum(count_csv_rows(f) for f in out_dir.rglob("*_Flow.csv"))
    elif engine == "nfstream":
        r = run_measured(driver_cmd("nfstream-count", pcap, out_dir / "unused.csv"), timeout=timeout)
        m = re.search(r"^flows=(\d+)", r["stderr"] or "", re.M)
        flows = int(m.group(1)) if m else 0
    else:
        csv_path = out_dir / "flows.csv"
        r = run_measured(driver_cmd("cicflowmeter-sniffer", pcap, csv_path), timeout=timeout)
        flows = count_csv_rows(csv_path) if csv_path.exists() else 0
    return {"engine": ENGINE_NAME[engine], "ok": (r["rc"] == 0 and not r["timed_out"]),
            "seconds": r["seconds"], "peak_rss_mib": r["peak_rss_mib"], "flows": flows,
            "rc": r["rc"], "timed_out": r["timed_out"],
            "note": (r["stderr"] or r["stdout"]).strip()[:300]}


def run_cross_engine(engines=None, workloads=None, reps: int = 0, resume: bool = True) -> Path:
    """RQ1/RQ2 measurement loop; every run is appended to RAW/comparison.json."""
    engines = engines or ENGINE_ORDER
    workloads = workloads or list(WORKLOADS)
    out_path = RAW / "comparison.json"
    rows = []
    if resume and out_path.exists():
        rows = json.loads(out_path.read_text(encoding="utf-8"))["rows"]
    done = {(r["engine"], r["workload"], r["rep"]) for r in rows}
    payload = {"meta": environment(), "rows": rows}
    for wl in workloads:
        spec = WORKLOADS[wl]
        path = spec["path"]
        if not path.exists():
            print(f"[skip] workload {wl}: {path} missing", flush=True)
            continue
        packets = count_packets(path)
        size = path.stat().st_size
        n_reps = reps or REPS[spec["class"]]
        print(f"\n=== {wl}: {packets:,} packets, {size / 1e9:.2f} GB, reps={n_reps} ===", flush=True)
        for rep in range(1, n_reps + 1):
            order = ENGINE_ORDER[rep - 1:] + ENGINE_ORDER[:rep - 1]  # rotate to share cache bias
            for eng in order:
                if eng not in engines or (ENGINE_NAME[eng], wl, rep) in done:
                    continue
                # The Python engine cannot finish a full capture within its 15-minute budget;
                # it was run once per full capture, as recorded.
                if eng == "cicflowmeter" and spec["class"] == "big" and rep > 1 and not reps:
                    continue
                timeout = TIMEOUTS[(eng, spec["class"])]
                print(f"[run ] {eng:13s} x {wl:16s} rep{rep} (timeout {timeout}s)", flush=True)
                t0 = time.perf_counter()
                try:
                    row = run_engine(eng, path, RAW / "engine_out" / eng / wl / f"rep{rep}", timeout)
                except Exception as e:  # noqa: BLE001
                    row = {"engine": ENGINE_NAME[eng], "ok": False, "seconds": 0.0, "peak_rss_mib": 0.0,
                           "flows": 0, "rc": -1, "timed_out": False, "note": f"exception: {e}"}
                row.update({"workload": wl, "rep": rep, "packets": packets, "size_bytes": size,
                            "label": spec["label"], "wall_seconds": round(time.perf_counter() - t0, 3)})
                row["seconds"] = round(float(row.get("seconds") or 0.0), 4)
                row["peak_rss_mib"] = round(float(row.get("peak_rss_mib") or 0.0), 3)
                row["packets_per_second"] = (round(packets / row["seconds"], 1)
                                             if row["seconds"] > 0 and packets else 0.0)
                rows.append(row)
                payload["rows"] = rows
                write_json(out_path, payload)
                print(f"      -> ok={row['ok']} sec={row['seconds']} pps={row['packets_per_second']:,.0f} "
                      f"rss={row['peak_rss_mib']} MiB flows={row['flows']}", flush=True)
    return out_path


def count_packets(path: Path) -> int:
    """Packets in a capture (classic PCAP walk; dpkt for PCAPNG), cached in RAW."""
    cache_file = RAW / "packet_counts.json"
    cache = json.loads(cache_file.read_text(encoding="utf-8")) if cache_file.exists() else {}
    key = str(path)
    if key not in cache:
        with open(path, "rb") as fh:
            magic = fh.read(4)
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            cache[key] = count_pcap(path)
        else:
            import dpkt
            with open(path, "rb") as fh:
                reader = dpkt.pcapng.Reader(fh) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(fh)
                cache[key] = sum(1 for _ in reader)
        write_json(cache_file, cache)
    return cache[key]

# --- from scripts/compare_outputs.py ---
EXPECTED_COLUMNS = [
    "Flow ID",
    "Src IP",
    "Src Port",
    "Dst IP",
    "Dst Port",
    "Protocol",
    "Timestamp",
    "Flow Duration",
    "Total Fwd Packet",
    "Total Bwd packets",
    "Total Length of Fwd Packet",
    "Total Length of Bwd Packet",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Packet Length Min",
    "Packet Length Max",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWR Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Fwd Segment Size Avg",
    "Bwd Segment Size Avg",
    "Fwd Bytes/Bulk Avg",
    "Fwd Packet/Bulk Avg",
    "Fwd Bulk Rate Avg",
    "Bwd Bytes/Bulk Avg",
    "Bwd Packet/Bulk Avg",
    "Bwd Bulk Rate Avg",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "FWD Init Win Bytes",
    "Bwd Init Win Bytes",
    "Fwd Act Data Pkts",
    "Fwd Seg Size Min",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
    "Label",
]

KEY_COLUMNS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol"]

META_COLUMNS = {"Flow ID", "Timestamp", "Label", *KEY_COLUMNS}

NUMERIC_FEATURES = [column for column in EXPECTED_COLUMNS if column not in META_COLUMNS]

def _load_csv(path: Path) -> pd.DataFrame:
    if not path.is_file():
        raise FileNotFoundError(path)
    frame = pd.read_csv(path, low_memory=False)
    frame.columns = [str(column).strip() for column in frame.columns]
    missing = [column for column in EXPECTED_COLUMNS if column not in frame.columns]
    extra = [column for column in frame.columns if column not in EXPECTED_COLUMNS]
    if missing or extra:
        raise ValueError(f"schema mismatch for {path}: missing={missing}, extra={extra}")
    return frame[EXPECTED_COLUMNS].copy()

def _match_keys(frame: pd.DataFrame) -> pd.Series:
    src_ips = frame["Src IP"].astype(str).str.lower()
    dst_ips = frame["Dst IP"].astype(str).str.lower()
    src_ports = pd.to_numeric(frame["Src Port"], errors="coerce").fillna(0).astype("int64")
    dst_ports = pd.to_numeric(frame["Dst Port"], errors="coerce").fillna(0).astype("int64")
    protocols = pd.to_numeric(frame["Protocol"], errors="coerce").fillna(0).astype("int64")
    keys = []
    for values in zip(src_ips, src_ports, dst_ips, dst_ports, protocols):
        src_ip, src_port, dst_ip, dst_port, protocol = values
        first, second = sorted(((src_ip, int(src_port)), (dst_ip, int(dst_port))))
        keys.append(f"{first[0]}|{first[1]}|{second[0]}|{second[1]}|{int(protocol)}")
    return pd.Series(keys, index=frame.index, dtype="string")

def _direction_keys(frame: pd.DataFrame) -> pd.Series:
    src_ips = frame["Src IP"].astype(str).str.lower()
    dst_ips = frame["Dst IP"].astype(str).str.lower()
    src_ports = pd.to_numeric(frame["Src Port"], errors="coerce").fillna(0).astype("int64")
    dst_ports = pd.to_numeric(frame["Dst Port"], errors="coerce").fillna(0).astype("int64")
    values = (
        src_ips
        + ":"
        + src_ports.astype(str)
        + ">"
        + dst_ips
        + ":"
        + dst_ports.astype(str)
    )
    return values.astype("string")

def _valid_key_mask(frame: pd.DataFrame) -> pd.Series:
    src_ports = pd.to_numeric(frame["Src Port"], errors="coerce")
    dst_ports = pd.to_numeric(frame["Dst Port"], errors="coerce")
    protocols = pd.to_numeric(frame["Protocol"], errors="coerce")
    valid = (
        src_ports.between(0, 65535)
        & dst_ports.between(0, 65535)
        & protocols.between(0, 255)
    )
    for column in ("Src IP", "Dst IP"):
        for value in frame[column]:
            try:
                ipaddress.ip_address(str(value))
            except ValueError:
                valid.loc[value.name] = False
    return valid.fillna(False)

def _timestamp_ns(frame: pd.DataFrame) -> pd.Series:
    return (
        pd.to_datetime(
            frame["Timestamp"],
            format="%d/%m/%Y %I:%M:%S %p",
            errors="coerce",
        )
        .astype("datetime64[ns]")
        .astype("int64")
    )

def _infer_timestamp_offset(java: pd.DataFrame, rust: pd.DataFrame) -> tuple[float, int]:
    java_time = _timestamp_ns(java)
    rust_time = _timestamp_ns(rust)
    java_valid = _valid_key_mask(java) & (java_time != np.iinfo(np.int64).min)
    rust_valid = _valid_key_mask(rust) & (rust_time != np.iinfo(np.int64).min)
    java_minimum = (
        pd.DataFrame({"key": _match_keys(java[java_valid]), "time": java_time[java_valid]})
        .groupby("key", sort=False)["time"]
        .min()
    )
    rust_minimum = (
        pd.DataFrame({"key": _match_keys(rust[rust_valid]), "time": rust_time[rust_valid]})
        .groupby("key", sort=False)["time"]
        .min()
    )
    common = java_minimum.index.intersection(rust_minimum.index)
    if len(common) == 0:
        return 0.0, 0
    deltas = (
        java_minimum.loc[common].to_numpy(dtype=np.int64)
        - rust_minimum.loc[common].to_numpy(dtype=np.int64)
    ) / 1_000_000_000
    plausible = deltas[np.isfinite(deltas) & (np.abs(deltas) <= 172_800)]
    if len(plausible) == 0:
        return 0.0, 0
    return float(np.median(plausible)), int(len(plausible))

def _prepare(frame: pd.DataFrame, timestamp_offset_seconds: float) -> pd.DataFrame:
    prepared = frame.copy()
    prepared["_match_key"] = _match_keys(prepared)
    prepared["_raw_start_ns"] = _timestamp_ns(prepared)
    prepared["_start_ns"] = prepared["_raw_start_ns"] - round(
        timestamp_offset_seconds * 1_000_000_000
    )
    prepared["_start_second"] = (prepared["_start_ns"] // 1_000_000_000).astype(str)
    prepared["_flow_key"] = (
        prepared["_match_key"]
        + "|"
        + _direction_keys(prepared)
        + "|"
        + prepared["_start_second"]
    )
    prepared["_duration"] = pd.to_numeric(prepared["Flow Duration"], errors="coerce")
    prepared["_total_packets"] = pd.to_numeric(
        prepared["Total Fwd Packet"], errors="coerce"
    ).fillna(0) + pd.to_numeric(
        prepared["Total Bwd packets"], errors="coerce"
    ).fillna(0)
    prepared["_total_bytes"] = pd.to_numeric(
        prepared["Total Length of Fwd Packet"], errors="coerce"
    ).fillna(0) + pd.to_numeric(
        prepared["Total Length of Bwd Packet"], errors="coerce"
    ).fillna(0)
    prepared["_row_order"] = np.arange(len(prepared), dtype=np.int64)
    key_counts = prepared.groupby("_flow_key", sort=False)["_flow_key"].transform("size")
    prepared["_singleton"] = key_counts == 1
    prepared["_valid_identity"] = _valid_key_mask(prepared) & (
        prepared["_raw_start_ns"] != np.iinfo(np.int64).min
    )
    prepared["_eligible"] = prepared["_singleton"] & prepared["_valid_identity"]
    prepared = prepared.sort_values(
        ["_flow_key", "_start_ns", "_row_order"],
        na_position="last",
        kind="mergesort",
    )
    return prepared.reset_index(drop=True)

def _finite_or_none(value: float) -> float | None:
    return float(value) if math.isfinite(float(value)) else None

def _feature_metrics(
    java: pd.Series,
    rust: pd.Series,
    feature: str,
    rtol: float,
    atol: float,
) -> dict:
    java_values = pd.to_numeric(java, errors="coerce").to_numpy(dtype=np.float64)
    rust_values = pd.to_numeric(rust, errors="coerce").to_numpy(dtype=np.float64)
    n_rows = len(java_values)
    mask = ~np.isnan(java_values) & ~np.isnan(rust_values)
    count = int(mask.sum())
    missing_cells = n_rows - count
    if count == 0:
        return {
            "feature": feature,
            "n_rows": n_rows,
            "n_flows": 0,
            "missing_cells": missing_cells,
            "nonfinite_mismatch_cells": 0,
            "exact_flows": 0,
            "exact_flow_rate": 0.0,
            "mae": 0.0,
            "max_diff": 0.0,
            "pearson": None,
            "status": "MISSING" if n_rows else "NO_DATA",
        }

    left = java_values[mask]
    right = rust_values[mask]
    same_infinity = np.isinf(left) & np.isinf(right) & (np.signbit(left) == np.signbit(right))
    comparable = np.isfinite(left) & np.isfinite(right)
    nonfinite_mismatch_cells = int(count - np.count_nonzero(comparable | same_infinity))
    differences = np.full(count, np.inf, dtype=np.float64)
    differences[comparable] = np.abs(left[comparable] - right[comparable])
    differences[same_infinity] = 0.0
    close = (left == right) | np.isclose(
        left,
        right,
        rtol=rtol,
        atol=atol,
        equal_nan=False,
    )
    exact = missing_cells == 0 and nonfinite_mismatch_cells == 0 and bool(np.all(close))
    exact_flows = int(np.count_nonzero(close))
    finite_differences = differences[np.isfinite(differences)]
    mae = float(np.mean(finite_differences)) if len(finite_differences) else math.inf
    max_diff = float(np.max(finite_differences)) if len(finite_differences) else math.inf

    finite_left = left[comparable]
    finite_right = right[comparable]
    pearson = None
    if len(comparable) > 1:
        if np.std(finite_left) > 0 and np.std(finite_right) > 0:
            correlation = np.corrcoef(finite_left, finite_right)[0, 1]
            if math.isfinite(float(correlation)):
                pearson = float(correlation)
    if exact:
        status = "EXACT"
    elif nonfinite_mismatch_cells == 0 and pearson is not None and pearson > 0.999:
        status = "CONCORDANT"
    else:
        status = "DISCREPANCY"
    return {
        "feature": feature,
        "n_rows": n_rows,
        "n_flows": count,
        "missing_cells": missing_cells,
        "nonfinite_mismatch_cells": nonfinite_mismatch_cells,
        "exact_flows": exact_flows,
        "exact_flow_rate": exact_flows / count,
        "mae": _finite_or_none(mae),
        "max_diff": _finite_or_none(max_diff),
        "pearson": pearson,
        "status": status,
    }

def compare_csvs(
    java_csv_path: str | os.PathLike[str],
    rust_csv_path: str | os.PathLike[str],
    rtol: float = 1e-9,
    atol: float = 1e-6,
) -> dict:
    java_path = Path(java_csv_path)
    rust_path = Path(rust_csv_path)
    java_raw = _load_csv(java_path)
    rust_raw = _load_csv(rust_path)
    timestamp_offset_seconds, timestamp_offset_samples = _infer_timestamp_offset(
        java_raw, rust_raw
    )
    java = _prepare(java_raw, timestamp_offset_seconds)
    rust = _prepare(rust_raw, 0.0)
    merged = java[java["_eligible"]].merge(
        rust[rust["_eligible"]],
        on="_flow_key",
        how="inner",
        suffixes=("_java", "_rust"),
        sort=False,
    )

    features = [
        _feature_metrics(
            merged[f"{feature}_java"],
            merged[f"{feature}_rust"],
            feature,
            rtol,
            atol,
        )
        for feature in NUMERIC_FEATURES
    ]
    exact = sum(feature["status"] == "EXACT" for feature in features)
    concordant = sum(feature["status"] == "CONCORDANT" for feature in features)
    discrepancies = sum(feature["status"] == "DISCREPANCY" for feature in features)
    missing = sum(feature["status"] == "MISSING" for feature in features)
    no_data = sum(feature["status"] == "NO_DATA" for feature in features)
    matched = len(merged)
    timestamp_matches = int(
        (merged["_raw_start_ns_java"] == merged["_raw_start_ns_rust"]).sum()
    )
    normalized_timestamp_matches = int(
        (merged["_start_ns_java"] == merged["_start_ns_rust"]).sum()
    )
    label_matches = int(
        (
            merged["Label_java"].fillna("")
            == merged["Label_rust"].fillna("")
        ).sum()
    )
    flow_id_matches = int(
        (
            merged["Flow ID_java"].fillna("")
            == merged["Flow ID_rust"].fillna("")
        ).sum()
    )
    finite_mae = [
        feature["mae"] for feature in features if feature["mae"] is not None
    ]
    finite_pearson = [
        feature["pearson"]
        for feature in features
        if feature["pearson"] is not None
    ]
    exact_cells = sum(feature["exact_flows"] for feature in features)
    compared_cells = sum(feature["n_flows"] for feature in features)
    expected_cells = sum(feature["n_rows"] for feature in features)
    missing_cells = sum(feature["missing_cells"] for feature in features)
    nonfinite_mismatch_cells = sum(
        feature["nonfinite_mismatch_cells"] for feature in features
    )
    exact_flow_rates = [
        feature["exact_flow_rate"]
        for feature in features
        if feature["exact_flow_rate"] is not None
    ]
    java_key_counts = java.groupby("_flow_key", sort=False).size()
    rust_key_counts = rust.groupby("_flow_key", sort=False).size()
    java_ambiguous_rows = int((~java["_eligible"]).sum())
    rust_ambiguous_rows = int((~rust["_eligible"]).sum())
    java_invalid_rows = int((~java["_valid_identity"]).sum())
    rust_invalid_rows = int((~rust["_valid_identity"]).sum())
    return {
        "java_csv": str(java_path.resolve()),
        "rust_csv": str(rust_path.resolve()),
        "rtol": rtol,
        "atol": atol,
        "schema_columns": len(EXPECTED_COLUMNS),
        "numeric_features": len(NUMERIC_FEATURES),
        "java_flows": int(len(java_raw)),
        "rust_flows": int(len(rust_raw)),
        "java_unique_5tuples": int(java["_match_key"].nunique()),
        "rust_unique_5tuples": int(rust["_match_key"].nunique()),
        "java_unique_flow_keys": int(java["_flow_key"].nunique()),
        "rust_unique_flow_keys": int(rust["_flow_key"].nunique()),
        "java_duplicate_flow_keys": int((java_key_counts > 1).sum()),
        "rust_duplicate_flow_keys": int((rust_key_counts > 1).sum()),
        "java_ambiguous_flow_rows": java_ambiguous_rows,
        "rust_ambiguous_flow_rows": rust_ambiguous_rows,
        "java_invalid_identity_rows": java_invalid_rows,
        "rust_invalid_identity_rows": rust_invalid_rows,
        "java_rust_timestamp_offset_seconds": timestamp_offset_seconds,
        "timestamp_offset_samples": timestamp_offset_samples,
        "matched_flows": matched,
        "java_unmatched_flows": int(len(java_raw) - matched),
        "rust_unmatched_flows": int(len(rust_raw) - matched),
        "timestamp_matches": timestamp_matches,
        "normalized_timestamp_matches": normalized_timestamp_matches,
        "label_matches": label_matches,
        "flow_id_matches": flow_id_matches,
        "features_exact": exact,
        "features_concordant": concordant,
        "features_discrepancy": discrepancies,
        "features_missing": missing,
        "features_no_data": no_data,
        "exact_feature_rate": exact / len(NUMERIC_FEATURES),
        "exact_numeric_cells": exact_cells,
        "expected_numeric_cells": expected_cells,
        "compared_numeric_cells": compared_cells,
        "missing_numeric_cells": missing_cells,
        "nonfinite_mismatch_cells": nonfinite_mismatch_cells,
        "exact_numeric_cell_rate": exact_cells / expected_cells if expected_cells else 0.0,
        "mean_feature_exact_flow_rate": (
            float(np.mean(exact_flow_rates)) if exact_flow_rates else None
        ),
        "mean_feature_mae": float(np.mean(finite_mae)) if finite_mae else None,
        "mean_feature_pearson": (
            float(np.mean(finite_pearson)) if finite_pearson else None
        ),
        "features": features,
    }

def _print_report(result: dict) -> None:
    print("=" * 96)
    print("CICFlowMeter Java vs Rust 84-column parity assessment")
    print("=" * 96)
    print(f"Java CSV                 : {result['java_csv']}")
    print(f"Rust CSV                 : {result['rust_csv']}")
    print(f"Schema columns           : {result['schema_columns']}")
    print(f"Java flows               : {result['java_flows']:,}")
    print(f"Rust flows               : {result['rust_flows']:,}")
    print(f"Matched flows            : {result['matched_flows']:,}")
    print(f"Java unmatched flows     : {result['java_unmatched_flows']:,}")
    print(f"Rust unmatched flows     : {result['rust_unmatched_flows']:,}")
    print(
        f"Quarantined rows        : Java {result['java_ambiguous_flow_rows']:,}; "
        f"Rust {result['rust_ambiguous_flow_rows']:,}"
    )
    print(
        f"Invalid identity rows    : Java {result['java_invalid_identity_rows']:,}; "
        f"Rust {result['rust_invalid_identity_rows']:,}"
    )
    print(f"Raw timestamp matches    : {result['timestamp_matches']:,}")
    print(
        f"Timezone-normalized times: {result['normalized_timestamp_matches']:,} "
        f"(offset {result['java_rust_timestamp_offset_seconds']:+.0f}s)"
    )
    print(f"Label matches            : {result['label_matches']:,}")
    print(f"Raw Flow ID matches      : {result['flow_id_matches']:,}")
    print()
    print(
        f"Numeric features         : {result['numeric_features']} "
        f"(exact {result['features_exact']}, concordant {result['features_concordant']}, "
        f"discrepant {result['features_discrepancy']}, missing {result['features_missing']}, "
        f"no data {result['features_no_data']})"
    )
    print()
    print("=" * 112)
    print(
        f"{'Feature':<31} {'Flows':>10} {'MAE':>16} {'Max Diff':>16} "
        f"{'Pearson r':>12} {'Status':<14}"
    )
    print("-" * 112)
    for feature in result["features"]:
        mae = "-" if feature["mae"] is None else f"{feature['mae']:.6e}"
        max_diff = "-" if feature["max_diff"] is None else f"{feature['max_diff']:.6e}"
        pearson = "-" if feature["pearson"] is None else f"{feature['pearson']:.6f}"
        print(
            f"{feature['feature']:<31} {feature['n_flows']:>10,} "
            f"{mae:>16} {max_diff:>16} {pearson:>12} {feature['status']:<14}"
        )
    print("=" * 112)
    print(
        f"Exact numeric-feature rate: {result['exact_feature_rate'] * 100:.2f}% "
        f"({result['features_exact']}/{result['numeric_features']})"
    )
    print(
        f"Exact numeric-cell rate:   {result['exact_numeric_cell_rate'] * 100:.2f}% "
        f"({result['exact_numeric_cells']:,}/{result['expected_numeric_cells']:,}; "
        f"missing {result['missing_numeric_cells']:,}; non-finite mismatches "
        f"{result['nonfinite_mismatch_cells']:,})"
    )
    print("=" * 112)

# --- from scripts/aggregate_concordance.py ---
GROUPS = {
    "Flow duration & directional packet counts": [
        "Flow Duration", "Total Fwd Packet", "Total Bwd packets"],
    "Payload length statistics": [
        "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
        "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min",
        "Bwd Packet Length Mean", "Bwd Packet Length Std", "Packet Length Min",
        "Packet Length Max", "Packet Length Mean", "Packet Length Std",
        "Packet Length Variance", "Average Packet Size", "Fwd Segment Size Avg",
        "Bwd Segment Size Avg", "Fwd Header Length", "Fwd Header Length.1",
        "Bwd Header Length", "Fwd Seg Size Min"],
    "Throughput & packet rates": [
        "Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s"],
    "TCP control flags": [
        "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count",
        "ACK Flag Count", "URG Flag Count", "CWR Flag Count", "ECE Flag Count"],
    "Initial advertised window": ["FWD Init Win Bytes", "Bwd Init Win Bytes"],
    "Inter-arrival time metrics": [
        "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
        "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max",
        "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std",
        "Bwd IAT Max", "Bwd IAT Min"],
    "Subflow packet & byte density": [
        "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets",
        "Subflow Bwd Bytes"],
    "Bulk transfer & burst moments": [
        "Fwd Bytes/Bulk Avg", "Fwd Packet/Bulk Avg", "Fwd Bulk Rate Avg",
        "Bwd Bytes/Bulk Avg", "Bwd Packet/Bulk Avg", "Bwd Bulk Rate Avg"],
    "Active/idle Markov bursts": [
        "Active Mean", "Active Std", "Active Max", "Active Min",
        "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
        "Fwd Act Data Pkts", "Down/Up Ratio"],
}

# --- from paper-20-Oct/compare/scripts/make_figures.py ---
ENGINE_ALIAS = {
    "rust_cicflow": "rust",
    "java_cicflowmeter": "java",
    "python_cicflowmeter": "cicflowmeter",
    "nfstream": "nfstream",
    "zeek": "zeek",
}

ENGINE_LABEL = {
    "java": "Java CICFlowMeter v4.0",
    "cicflowmeter": "Python cicflowmeter 0.2.0",
    "zeek": "Zeek 6.0.4",
    "nfstream": "NFStream 6.6.0",
    "rust": "Rust-CICFlow (this work)",
}

ENGINE_COLOR = {
    "java": "#4c72b0",
    "cicflowmeter": "#c44e52",
    "zeek": "#8172b3",
    "nfstream": "#937860",
    "rust": "#55a868",
}

WORKLOAD_ORDER = ["sample_43", "real_402", "synthetic_50k",
                  "friday_prefix", "wednesday_prefix", "friday", "wednesday"]

WORKLOAD_LABEL = {
    "sample_43": "CIC Sample\n(43 pkts)",
    "real_402": "Real Mixed\n(402 pkts)",
    "synthetic_50k": "Synthetic\n(50k pkts)",
    "friday_prefix": "Friday-WH\n(0.5M prefix)",
    "wednesday_prefix": "Wednesday-WH\n(0.5M prefix)",
    "friday": "Friday-WH\n(full)",
    "wednesday": "Wednesday-WH\n(full)",
}

SPEEDUP_LABEL = {
    "synthetic_50k": "Synthetic\n(50k pkts)",
    "friday_prefix": "Friday\n(500k prefix)",
    "wednesday_prefix": "Wednesday\n(500k prefix)",
    "friday": "Friday\n(full, 10.0M)",
    "wednesday": "Wednesday\n(full, 13.8M)",
}

ROW_LABEL = {
    "sample_43": "CIC sample",
    "real_402": "Real mixed",
    "synthetic_50k": "Synthetic 50k",
    "friday_prefix": "Friday (prefix)",
    "wednesday_prefix": "Wednesday (prefix)",
    "friday": "Friday (full)",
    "wednesday": "Wednesday (full)",
}

def load_rows() -> list[dict]:
    data = json.loads((RAW / "comparison.json").read_text(encoding="utf-8"))
    return data["rows"]

def aggregate(rows: list[dict]) -> dict:
    """(workload, engine) -> median seconds, max peak RSS, pps, flows, ok."""
    buckets: dict[tuple[str, str], list[dict]] = {}
    for r in rows:
        eng = ENGINE_ALIAS.get(r["engine"], r["engine"])
        buckets.setdefault((r["workload"], eng), []).append(r)

    agg = {}
    for (wl, eng), rs in buckets.items():
        ok_rows = [r for r in rs if r["ok"] and r["seconds"] > 0]
        seconds = statistics.median([r["seconds"] for r in ok_rows]) if ok_rows else None
        packets = rs[0]["packets"]
        pps_runs = [packets / r["seconds"] for r in ok_rows]
        agg[(wl, eng)] = {
            "workload": wl,
            "engine": eng,
            "runs": len(rs),
            "ok_runs": len(ok_rows),
            "ok": bool(ok_rows),
            "seconds_median": seconds,
            "seconds_mean": statistics.mean([r["seconds"] for r in ok_rows]) if ok_rows else None,
            "seconds_std": statistics.stdev([r["seconds"] for r in ok_rows]) if len(ok_rows) > 1 else 0.0,
            "seconds_min": min((r["seconds"] for r in ok_rows), default=None),
            "seconds_max": max((r["seconds"] for r in ok_rows), default=None),
            "packets": packets,
            "size_bytes": rs[0]["size_bytes"],
            "pps": (packets / seconds) if seconds else None,
            "pps_std": statistics.stdev(pps_runs) if len(pps_runs) > 1 else 0.0,
            "peak_rss_mib": max(r["peak_rss_mib"] for r in rs) if rs else None,
            "rss_std": statistics.stdev([r["peak_rss_mib"] for r in ok_rows]) if len(ok_rows) > 1 else 0.0,
            "flows": (int(statistics.median([r.get("flows") or 0 for r in ok_rows]))
                      if ok_rows else None),
            "timed_out": any(r.get("timed_out") for r in rs),
        }
    return agg

def ensure_engine_keys(agg):
    wls = [w for w in WORKLOAD_ORDER if any(k[0] == w for k in agg)]
    for wl in wls:
        for eng in FIG_ENGINE_ORDER:
            agg.setdefault((wl, eng), {
                "workload": wl, "engine": eng, "runs": 0, "ok_runs": 0,
                "ok": False, "seconds_median": None, "seconds_mean": None,
                "seconds_std": 0.0, "seconds_min": None, "seconds_max": None,
                "packets": 0, "size_bytes": 0, "pps": None, "pps_std": 0.0,
                "peak_rss_mib": None, "rss_std": 0.0, "flows": 0, "timed_out": False,
            })
    return wls

def grouped_bars(agg, workloads, value_key, ylabel, title, out_name,
                 log=True, scale=1.0, unit_fmt="{:.3g}", ylim=None):
    x = np.arange(len(workloads))
    n = len(FIG_ENGINE_ORDER)
    width = 0.8 / n

    all_vals = [float(agg[(wl, eng)].get(value_key) or 0.0) / scale
                for wl in workloads for eng in FIG_ENGINE_ORDER]
    pos = [v for v in all_vals if v > 0]
    lo = (min(pos) / 3.0) if pos else 1.0
    hi = (max(pos) * 6.0) if pos else 1.0
    floor = lo * 1.6

    fig, ax = plt.subplots(figsize=(7.15, 3.5))
    for i, eng in enumerate(FIG_ENGINE_ORDER):
        vals = []
        for wl in workloads:
            v = agg[(wl, eng)].get(value_key)
            vals.append(float(v) / scale if v else 0.0)
        xs = x + (i - (n - 1) / 2) * width
        plotted = [v if v > 0 else np.nan for v in vals]
        bars = ax.bar(xs, plotted, width * 0.95, label=ENGINE_LABEL[eng],
                      color=ENGINE_COLOR[eng], edgecolor="black", linewidth=0.45,
                      zorder=3)
        # failed runs: hatched marker at the axis floor
        for xi, v in zip(xs, vals):
            if v <= 0:
                ax.bar([xi], [floor], width * 0.95, color=ENGINE_COLOR[eng],
                       edgecolor="black", linewidth=0.45, hatch="///", alpha=0.55,
                       zorder=2)
                ax.annotate("fail", (xi, floor * 1.25), ha="center", va="bottom",
                            rotation=90, fontsize=5.6, color="black")
        for bar, v in zip(bars, vals):
            if v > 0:
                ax.annotate(unit_fmt.format(v), (bar.get_x() + bar.get_width() / 2,
                            v * 1.10), ha="center", va="bottom", rotation=90,
                            fontsize=5.4, color="black")

    ax.set_xticks(x)
    ax.set_xticklabels([WORKLOAD_LABEL.get(w, w) for w in workloads])
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    if log:
        ax.set_yscale("log")
        ax.set_ylim(*(ylim if ylim else (lo, hi)))
    elif ylim:
        ax.set_ylim(*ylim)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.20), ncol=3,
              frameon=False, columnspacing=1.4, handlelength=1.4)
    ax.grid(True, which="both", axis="y")

    fig.tight_layout()
    _text_overlaps(fig, ax, out_name)
    _save(fig, out_name)
    plt.close(fig)

def _text_overlaps(fig, ax, name):
    """Report overlapping text items and text-over-bar collisions in a figure."""
    from matplotlib.transforms import Bbox
    fig.canvas.draw()
    r = fig.canvas.get_renderer()
    items = []
    for t in ax.texts:
        if t.get_text().strip():
            items.append((t.get_text()[:24], t.get_window_extent(renderer=r)))
    for lbl in list(ax.get_xticklabels()) + list(ax.get_yticklabels()):
        if lbl.get_text().strip():
            items.append((lbl.get_text()[:24], lbl.get_window_extent(renderer=r)))
    leg = ax.get_legend()
    if leg is not None:
        for t in leg.get_texts():
            items.append((t.get_text()[:24], t.get_window_extent(renderer=r)))
    bad = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            inter = Bbox.intersection(items[i][1], items[j][1])
            if inter is not None and inter.width > 1.5 and inter.height > 1.5:
                bad.append(("text/text", items[i][0], items[j][0],
                            round(inter.width, 1), round(inter.height, 1)))
    # text drawn on top of a bar body (visually merged, unreadable).  Bars on a log
    # axis start at y=0, whose transform is -inf, so their window extent is meaningless;
    # only bars with a positive base (the hatched "failed" markers) are checked.
    bars = [p for p in ax.patches
            if p.get_width() > 0 and p.get_height() > 0 and p.get_y() > 0]
    for text, tb in items:
        for b in bars:
            try:
                bb = b.get_window_extent(renderer=r)
            except Exception:
                continue
            inter = Bbox.intersection(tb, bb)
            if inter is not None and inter.width > 2.5 and inter.height > 2.5:
                bad.append(("text/bar", text, "", round(inter.width, 1),
                            round(inter.height, 1)))
    if bad:
        print(f"[overlap] {name}: {len(bad)} collision(s)")
        for b in bad[:12]:
            print("    ", b)
    return bad

def _save(fig, out_name):
    """Write the vector PDF used by the report and a PNG preview."""
    fig.savefig(FIG / out_name, bbox_inches="tight")
    fig.savefig(FIG / (Path(out_name).stem + ".png"), bbox_inches="tight", dpi=300)

def speedup_figure(agg, workloads, out_name="rust_speedup.pdf"):
    """Vertical grouped bars: throughput of every engine relative to the canonical
    Java CICFlowMeter reference.

    Value = (Java wall-clock) / (engine wall-clock) on the same capture, i.e. how many
    times faster than Java the engine is.  Higher is better; Java itself is exactly
    1.0x, and Rust-CICFlow is the tallest bar on every workload.
    """
    engines = ["java", "cicflowmeter", "nfstream", "rust"]
    x = np.arange(len(workloads))
    n = len(engines)
    width = 0.8 / n

    data = {}
    vmax, vmin = 1.0, 1.0
    for eng in engines:
        vals = []
        for wl in workloads:
            base = agg[(wl, "java")].get("seconds_median")
            t = agg[(wl, eng)].get("seconds_median")
            v = (base / t) if base and t else np.nan
            vals.append(v)
            if np.isfinite(v):
                vmax = max(vmax, v)
                vmin = min(vmin, v)
        data[eng] = vals

    fig, ax = plt.subplots(figsize=(7.15, 3.7))
    for i, eng in enumerate(engines):
        vals = data[eng]
        xs = x + (i - (n - 1) / 2) * width
        label = ("Java CICFlowMeter v4.0 (reference, 1x)" if eng == "java"
                 else ENGINE_LABEL[eng])
        bars = ax.bar(xs, vals, width * 0.95, label=label,
                      color=ENGINE_COLOR[eng], edgecolor="black", linewidth=0.45,
                      zorder=3)
        for bar, v in zip(bars, vals):
            if np.isfinite(v):
                txt = f"{v:.2f}x" if v < 1 else f"{v:.1f}x"
                ax.annotate(txt,
                            (bar.get_x() + bar.get_width() / 2, v * 1.12),
                            ha="center", va="bottom", rotation=90, fontsize=5.4,
                            weight="bold" if eng == "rust" else "normal")

    ax.axhline(1.0, color="black", linewidth=0.9, linestyle="--", zorder=4)
    ax.set_yscale("log")
    ax.set_ylim(min(0.008, vmin / 2.0), vmax * 12.0)
    ax.set_xticks(x)
    ax.set_xticklabels([SPEEDUP_LABEL.get(w, WORKLOAD_LABEL.get(w, w)) for w in workloads])
    ax.set_ylabel("throughput vs. Java (x, log)")
    ax.set_title("Throughput relative to the Java CICFlowMeter reference "
                 "(higher is better)")
    ax.grid(True, which="both", axis="y")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.22), ncol=3,
              frameon=False, columnspacing=1.2, handlelength=1.3, fontsize=7.2)
    fig.tight_layout()
    _text_overlaps(fig, ax, out_name)
    _save(fig, out_name)
    plt.close(fig)

def _fmt_int(v):
    return f"{int(round(v)):,}".replace(",", "{,}") if v is not None else "--"

def _fmt_s(v):
    if v is None:
        return "--"
    return f"{v:.2f}" if v >= 10 else f"{v:.3f}"

def _fmt_rate(v):
    if v is None:
        return "--"
    return f"{int(round(v)):,}".replace(",", "{,}")

def _fmt_size(nbytes):
    if not nbytes:
        return "--"
    if nbytes >= 1e9:
        return f"{nbytes/1e9:.2f}\\,GB"
    return f"{nbytes/1e6:.2f}\\,MB"

def _write_tab(name, colspec, header_cells, rows):
    lines = [r"\begin{tabular}{" + colspec + "}", r"\toprule",
             " & ".join(header_cells) + r" \\", r"\midrule"]
    lines += rows
    lines += [r"\bottomrule", r"\end{tabular}", ""]
    (RAW / name).write_text("\n".join(lines), encoding="utf-8")

def write_tables(agg, workloads):
    labels = [ROW_LABEL[wl] for wl in workloads]

    # throughput
    rows = []
    for wl, label in zip(workloads, labels):
        a = agg[(wl, "rust")]
        cells = [_fmt_rate(agg[(wl, e)]["pps"]) for e in FIG_ENGINE_ORDER]
        rows.append(f"{label} & {_fmt_size(a['size_bytes'])} & {_fmt_int(a['packets'])} & "
                    + " & ".join(cells) + r" \\")
    _write_tab("tab_throughput.tex", "@{}lrrrrrr@{}",
               [r"\textbf{Workload}", r"\textbf{Size}", r"\textbf{Packets}",
                r"\textbf{Java}", r"\textbf{Python}", r"\textbf{NFStream}", r"\textbf{Rust-CICFlow}"], rows)

    # runtime
    rows = [f"{label} & " + " & ".join(_fmt_s(agg[(wl, e)]["seconds_median"])
                                       for e in FIG_ENGINE_ORDER) + r" \\"
            for wl, label in zip(workloads, labels)]
    _write_tab("tab_runtime.tex", "@{}lrrrr@{}",
               [r"\textbf{Workload}", r"\textbf{Java}", r"\textbf{Python}",
                r"\textbf{NFStream}", r"\textbf{Rust-CICFlow}"], rows)

    # peak memory
    rows = [f"{label} & " + " & ".join(_fmt_int(agg[(wl, e)]["peak_rss_mib"])
                                       for e in FIG_ENGINE_ORDER) + r" \\"
            for wl, label in zip(workloads, labels)]
    _write_tab("tab_memory.tex", "@{}lrrrr@{}",
               [r"\textbf{Workload}", r"\textbf{Java}", r"\textbf{Python}",
                r"\textbf{NFStream}", r"\textbf{Rust-CICFlow}"], rows)

    # flows
    rows = [f"{label} & " + " & ".join(_fmt_int(agg[(wl, e)]["flows"])
                                       for e in FIG_ENGINE_ORDER) + r" \\"
            for wl, label in zip(workloads, labels)]
    _write_tab("tab_flows.tex", "@{}lrrrr@{}",
               [r"\textbf{Workload}", r"\textbf{Java}", r"\textbf{Python}",
                r"\textbf{NFStream}", r"\textbf{Rust-CICFlow}"], rows)

    # drop the legacy row-fragment files if present
    for legacy in ("table_throughput.tex", "table_memory.tex",
                   "table_runtime.tex", "table_flows.tex"):
        (RAW / legacy).unlink(missing_ok=True)

def refresh_labels(agg, workloads):
    """Rebuild category labels from the measured packet counts."""
    names = {
        "sample_43": "CIC Sample",
        "real_402": "Real Mixed",
        "synthetic_50k": "Synthetic",
        "friday_prefix": "Friday-WH",
        "wednesday_prefix": "Wednesday-WH",
        "friday": "Friday-WH",
        "wednesday": "Wednesday-WH",
    }
    prefix = {"friday_prefix", "wednesday_prefix"}
    for wl in workloads:
        if wl in prefix:
            WORKLOAD_LABEL[wl] = f"{names[wl]}\n(0.5M prefix)"
            continue
        p = agg[(wl, "rust")]["packets"] or agg[(wl, "java")]["packets"] or 0
        if p >= 1_000_000:
            cnt = f"{p/1e6:.1f}M pkts"
        elif p >= 1000:
            cnt = f"{p/1000:.0f}k pkts"
        else:
            cnt = f"{p} pkts"
        WORKLOAD_LABEL[wl] = f"{names.get(wl, wl)}\n({cnt})"

# ---------------------------------------------------------------------------
# RQ1/RQ2 aggregation, tables and figures
# ---------------------------------------------------------------------------
def figures_rq1(comparison: Path | None = None) -> None:
    """Medians/maxima per (workload, engine), LaTeX tables and the four bar charts.

    An external comparison.json is copied into RAW first, so outputs never land next to it."""
    RAW.mkdir(parents=True, exist_ok=True)
    if comparison is not None and Path(comparison).resolve() != (RAW / "comparison.json").resolve():
        shutil.copyfile(comparison, RAW / "comparison.json")
    FIG.mkdir(parents=True, exist_ok=True)
    rows = [r for r in load_rows() if r["engine"] != "zeek"]
    agg = aggregate(rows)
    workloads = ensure_engine_keys(agg)
    refresh_labels(agg, workloads)
    summary = [agg[(wl, eng)] for wl in workloads for eng in FIG_ENGINE_ORDER]
    write_json(RAW / "summary.json", {"rows": summary})
    with open(RAW / "summary.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)
    write_tables(agg, workloads)
    grouped_bars(agg, workloads, "pps", ylabel="Throughput (10$^3$ packets/s, log scale)",
                 title="End-to-end ingestion throughput, measured per engine",
                 out_name="throughput_comparison.pdf", log=True, scale=1000.0, unit_fmt="{:.2f}")
    grouped_bars(agg, workloads, "seconds_median", ylabel="End-to-end wall-clock (s, log scale)",
                 title="End-to-end wall-clock time of the offline CLI, per engine",
                 out_name="runtime_comparison.pdf", log=True, unit_fmt="{:.2f}")
    grouped_bars(agg, workloads, "peak_rss_mib", ylabel="Peak RSS (MiB, log scale)",
                 title="Peak resident set size per engine", out_name="peak_memory.pdf", log=True,
                 unit_fmt="{:.0f}")
    speedup_figure(agg, [w for w in workloads if w in ("synthetic_50k", "friday_prefix",
                                                       "wednesday_prefix", "friday", "wednesday")])
    print(f"wrote {RAW / 'summary.json'}, tab_*.tex and figures in {FIG}")


# ---------------------------------------------------------------------------
# RQ2 latency, RQ3 scaling and hash back-ends (Rust-CICFlow only)
# ---------------------------------------------------------------------------
def latency(captures=("friday", "wednesday"), runs: int = 3) -> Path:
    """Per-packet latency with the built-in profiler (--latency-profile), separate from timing runs."""
    out = OUT / "rq2-latency"
    results = []
    for cap in captures:
        pcap = require(WORKLOADS[cap]["path"], "run `evaluate.py setup --download`")
        for run in range(1, runs + 1):
            work = _fresh(out / cap / f"run{run}")
            r = subprocess.run([str(RUST_BIN), "-r", str(pcap), "-o", str(work), "--format", "csv",
                                "--threads", "1", "--latency-profile", "--quiet"],
                               capture_output=True, text=True, check=True)
            line = next(l for l in (r.stdout + r.stderr).splitlines() if l.startswith("CICFLOW_SUMMARY"))
            fields = dict(re.findall(r"(\w+)=([^\s]+)", line))
            row = {"capture": cap, "run": run}
            for key in ("p50", "p90", "p99", "p999", "max"):  # recorded in ns, reported in us
                row[f"{key}_us"] = float(fields[f"lat_{key}_ns"]) / 1000 if f"lat_{key}_ns" in fields else None
            results.append(row)
            print(row, flush=True)
    df = pd.DataFrame(results)
    df.to_csv(out / "latency_runs.csv", index=False)
    df.groupby("capture").mean(numeric_only=True).drop(columns="run").to_csv(out / "latency_mean.csv")
    print(df.groupby("capture").mean(numeric_only=True))
    return out


def scaling(packets: int = 2_000_000, flows: int = 40_000, max_workers: int = 16, reps: int = 5) -> Path:
    """Sharded in-memory throughput for 1, 2, 4, ... workers (sharded_bench binary)."""
    out = OUT / "rq3-scaling"
    out.mkdir(parents=True, exist_ok=True)
    bench = require(RUST_BIN.with_name("sharded_bench" + RUST_BIN.suffix), "run `evaluate.py setup --build`")
    r = subprocess.run([str(bench), "--packets", str(packets), "--flows", str(flows),
                        "--max-workers", str(max_workers), "--reps", str(reps)],
                       capture_output=True, text=True, check=True)
    (out / "sharded_runs.csv").write_text(r.stdout, encoding="utf-8")
    df = pd.read_csv(out / "sharded_runs.csv")
    agg = df.groupby("workers")["throughput_pps"].mean().to_frame("mean_pps")
    agg["speedup"] = agg["mean_pps"] / agg["mean_pps"].iloc[0]
    agg["efficiency"] = agg["speedup"] / agg.index
    agg.to_csv(out / "scaling.csv")
    print(agg)
    return out


def hash_backends(pcap: Path = TEST_DATA / "benchmark_50k.pcap", runs: int = 3) -> Path:
    """End-to-end throughput of the three hash back-ends; their outputs must be identical."""
    out = OUT / "rq3-hash"
    packets = count_packets(require(pcap, "run `evaluate.py setup`"))
    rows, digests = [], {}
    for backend in ("ahash", "siphash", "fxhash"):
        for run in range(1, runs + 1):
            work = _fresh(out / backend / f"run{run}")
            r = run_measured([str(RUST_BIN), "-r", str(pcap), "-o", str(work), "--format", "csv", "--threads", "1",
                              "--hash-backend", backend, "--quiet"], timeout=600)
            rows.append({"backend": backend, "run": run, "seconds": r["seconds"],
                         "pps": packets / r["seconds"] if r["seconds"] else None})
            csv_file = next(work.glob("*_Flow.csv"))
            digests[backend] = sorted(csv_file.read_text(encoding="utf-8").splitlines()[1:])
    df = pd.DataFrame(rows)
    df.to_csv(out / "hash_runs.csv", index=False)
    print(df.groupby("backend")["pps"].mean())
    same = digests["ahash"] == digests["siphash"] == digests["fxhash"]
    print("identical features across back-ends:", same)
    return out


# ---------------------------------------------------------------------------
# RQ4 fidelity
# ---------------------------------------------------------------------------
RQ4 = OUT / "rq4"
RQ4_CAPTURES = {"friday": "Friday-WorkingHours", "wednesday": "Wednesday-workingHours"}


def fidelity_extract(captures=tuple(RQ4_CAPTURES)) -> None:
    """Java reference, Rust --compat and Rust default on the full enterprise captures."""
    require(JAVA_JAR, "run `evaluate.py setup --java`")
    for cap in captures:
        pcap = require(CIC_PCAP / f"{RQ4_CAPTURES[cap]}.pcap", "run `evaluate.py setup --download`")
        for name, cmd_dir in (("java", None), ("rust_compat", "--compat"), ("rust_default", None)):
            work = RQ4 / cap / name
            if any(work.glob("*_Flow.csv")):
                print(f"[keep] {work}")
                continue
            _fresh(work)
            cmd = java_cmd(pcap, work) if name == "java" else rust_cmd(RUST_BIN, pcap, work, *(
                [cmd_dir] if cmd_dir else []))
            print(f"[run ] {cap} {name}", flush=True)
            subprocess.run(cmd, cwd=work, check=True, stdout=subprocess.DEVNULL)


def fidelity_compare(captures=tuple(RQ4_CAPTURES)) -> None:
    """Feature-by-feature comparison, concordance by family, and normalised MAE."""
    for cap in captures:
        java = next((RQ4 / cap / "java").glob("*_Flow.csv"))
        rust = next((RQ4 / cap / "rust_compat").glob("*_Flow.csv"))
        result = compare_csvs(java, rust)
        _print_report(result)
        write_json(RQ4 / f"{cap}_parity.json", result)
        pd.DataFrame(result["features"]).to_csv(RQ4 / f"{cap}_features.csv", index=False)
    concordance_groups(RQ4)
    nmae(RQ4)
    flow_population(RQ4)


def concordance_groups(folder: Path = RQ4) -> None:
    frames = {}
    for capture in ("friday", "wednesday"):
        path = folder / f"{capture}_features.csv"
        if path.exists():
            frames[capture] = pd.read_csv(path).set_index("feature")
    rows = []
    for group, members in GROUPS.items():
        record = {"group": group, "features": len(members)}
        for capture, frame in frames.items():
            present = [m for m in members if m in frame.index]
            block = frame.loc[present]
            r = block["pearson"].dropna()
            record[f"{capture}_r"] = round(float(r.mean()), 4) if len(r) else float("nan")
            record[f"{capture}_min_r"] = round(float(r.min()), 4) if len(r) else float("nan")
            record[f"{capture}_exact"] = round(float(block["exact_flow_rate"].mean()), 4)
            record[f"{capture}_worst"] = f"{r.idxmin()} ({r.min():.3f})" if len(r) else "-"
        rows.append(record)
    out = pd.DataFrame(rows)
    out.to_csv(folder / "concordance_groups.csv", index=False)
    print(out.to_string(index=False))
    summary = {}
    for capture in frames:
        meta = json.loads((folder / f"{capture}_parity.json").read_text(encoding="utf-8"))
        summary[capture] = {
            "java_flows": meta["java_flows"], "rust_flows": meta["rust_flows"],
            "matched_flows": meta["matched_flows"], "java_unmatched": meta["java_unmatched_flows"],
            "rust_unmatched": meta["rust_unmatched_flows"], "features_exact": meta["features_exact"],
            "features_concordant": meta["features_concordant"],
            "features_discrepancy": meta["features_discrepancy"],
            "exact_cell_rate": round(meta["exact_numeric_cell_rate"], 4),
            "mean_r": round(meta["mean_feature_pearson"], 4),
            "mean_mae": round(meta["mean_feature_mae"], 1),
        }
    write_json(folder / "concordance_summary.json", summary)
    print(json.dumps(summary, indent=2))


def _family_of(feature: str) -> str:
    for family, members in GROUPS.items():
        if feature in members:
            return family
    return "Other"


def nmae(folder: Path = RQ4) -> None:
    """Scale-free parity: NMAE = MAE / mean(|Java value|) per feature, over the same pairs."""
    rows = []
    for capture in RQ4_CAPTURES:
        java_dir, rust_dir = folder / capture / "java", folder / capture / "rust_compat"
        if not java_dir.exists():
            continue
        java_raw = _load_csv(next(java_dir.glob("*_Flow.csv")))
        rust_raw = _load_csv(next(rust_dir.glob("*_Flow.csv")))
        offset, _ = _infer_timestamp_offset(java_raw, rust_raw)
        java, rust = _prepare(java_raw, offset), _prepare(rust_raw, 0.0)
        merged = java[java["_eligible"]].merge(rust[rust["_eligible"]], on="_flow_key", how="inner",
                                               suffixes=("_java", "_rust"), sort=False)
        print(f"{capture}: {len(merged):,} matched pairs", flush=True)
        for feature in NUMERIC_FEATURES:
            a = pd.to_numeric(merged[f"{feature}_java"], errors="coerce").to_numpy(np.float64)
            b = pd.to_numeric(merged[f"{feature}_rust"], errors="coerce").to_numpy(np.float64)
            ok = np.isfinite(a) & np.isfinite(b)
            a, b = a[ok], b[ok]
            if not len(a):
                continue
            mae = float(np.mean(np.abs(a - b)))
            scale = float(np.mean(np.abs(a)))
            identical = float(np.mean((a == b) | np.isclose(a, b, rtol=1e-9, atol=1e-6)))
            r = float(np.corrcoef(a, b)[0, 1]) if np.std(a) > 0 and np.std(b) > 0 else np.nan
            rows.append({"capture": capture, "feature": feature, "family": _family_of(feature), "pairs": len(a),
                         "identical_share": identical, "mae": mae, "mean_abs_java": scale,
                         "nmae": mae / scale if scale > 0 else (0.0 if mae == 0 else np.inf), "pearson": r})
    df = pd.DataFrame(rows)
    df.to_csv(folder / "parity_nmae.csv", index=False)
    overall = df.groupby("capture").agg(nmae_median=("nmae", "median"), identical=("identical_share", "mean"),
                                        below_1pct=("nmae", lambda s: int((s < 0.01).sum())),
                                        features=("feature", "count"))
    print(overall)


def flow_population(folder: Path = RQ4) -> None:
    """Records per teardown rule: the symmetric rule's reduction against the single-FIN rule."""
    rows = []
    for capture in RQ4_CAPTURES:
        counts = {}
        for name in ("java", "rust_compat", "rust_default"):
            files = list((folder / capture / name).glob("*_Flow.csv"))
            counts[name] = count_csv_rows(files[0]) if files else None
        if counts["rust_compat"] and counts["rust_default"]:
            counts["symmetric_rule_reduction_pct"] = round(
                100 * (1 - counts["rust_default"] / counts["rust_compat"]), 1)
        rows.append({"capture": capture, **counts})
    pd.DataFrame(rows).to_csv(folder / "flow_population.csv", index=False)
    print(pd.DataFrame(rows).to_string(index=False))


def published_nonfinite(csv_dir: Path) -> dict:
    """Records with a non-finite Flow Packets/s or Flow Bytes/s in the official
    CIC-IDS2017 MachineLearningCSV files."""
    total = bad_pkts = bad_both = 0
    for f in sorted(Path(csv_dir).glob("*.csv")):
        df = pd.read_csv(f, low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        pk = pd.to_numeric(df["Flow Packets/s"], errors="coerce")
        by = pd.to_numeric(df["Flow Bytes/s"], errors="coerce")
        total += len(df)
        nonfinite = ~np.isfinite(pk)
        bad_pkts += int(nonfinite.sum())
        bad_both += int((nonfinite & by.isna()).sum())
    result = {"records": total, "nonfinite_flow_packets_s": bad_pkts, "of_which_nan_flow_bytes_s": bad_both}
    write_json(RQ4 / "published_nonfinite.json", result)
    print(result)
    return result
