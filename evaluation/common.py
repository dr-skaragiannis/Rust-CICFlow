"""Shared paths, tool discovery, measurement primitives and engine drivers.

Every evaluation step runs the engines as separate processes and measures wall-clock
time and peak resident set size (RSS) of the whole process tree, exactly as the
original per-experiment scripts did. Locations can be overridden with environment
variables:

  RCF_DATA       datasets directory          (default: <repo>/datasets)
  RCF_OUT        evaluation output directory (default: <repo>/eval-out)
  RCF_JAVA_DIR   Java CICFlowMeter checkout  (default: <repo>/third_party/CICFlowMeter-java)
  RCF_RUST_BIN   Rust-CICFlow binary         (default: <repo>/target/release/cicflowmeter[.exe])
  RCF_RUST_HEAD  optional binary of the build before hardening (RQ5/RQ6 comparison)
  JAVA_HOME      JDK 11 used for Java CICFlowMeter
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

EVAL_DIR = Path(__file__).resolve().parent
REPO = EVAL_DIR.parent
EXE = ".exe" if os.name == "nt" else ""

DATA = Path(os.environ.get("RCF_DATA", REPO / "datasets"))
OUT = Path(os.environ.get("RCF_OUT", REPO / "eval-out"))
JAVA_DIR = Path(os.environ.get("RCF_JAVA_DIR", REPO / "third_party" / "CICFlowMeter-java"))
JAVA_COMMIT = "98a5ebad0df579cc8b43eedd3421b3ae87699901"
JAVA_JAR = JAVA_DIR / "target" / "CICFlowMeterV3-0.0.4-SNAPSHOT.jar"
JNETPCAP_DIR = JAVA_DIR / "jnetpcap" / ("win" if os.name == "nt" else "linux") / "jnetpcap-1.4.r1425"
RUST_BIN = Path(os.environ.get("RCF_RUST_BIN", REPO / "target" / "release" / f"cicflowmeter{EXE}"))
RUST_HEAD = Path(os.environ["RCF_RUST_HEAD"]) if os.environ.get("RCF_RUST_HEAD") else None

CIC_PCAP = DATA / "CIC-IDS2017" / "pcap"
TEST_DATA = REPO / "tests" / "data"


def java_exe() -> str:
    home = os.environ.get("JAVA_HOME")
    if home and (Path(home) / "bin" / f"java{EXE}").exists():
        return str(Path(home) / "bin" / f"java{EXE}")
    found = shutil.which("java")
    if not found:
        raise SystemExit("java not found: install JDK 11 and set JAVA_HOME")
    return found


def require(path: Path, hint: str) -> Path:
    if not Path(path).exists():
        raise SystemExit(f"missing {path}\n  -> {hint}")
    return Path(path)


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def environment() -> dict:
    meta = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "host": platform.node(),
        "os": platform.platform(),
        "cpu": platform.processor(),
        "python": sys.version.split()[0],
        "logical_cpus": os.cpu_count(),
        "rust_bin": str(RUST_BIN) if RUST_BIN.exists() else None,
        "java_jar": str(JAVA_JAR) if JAVA_JAR.exists() else None,
    }
    if psutil is not None:
        meta["ram_gib"] = round(psutil.virtual_memory().total / 2**30, 1)
    return meta

# --- from paper-20-Oct/compare/scripts/run_comparison.py ---
def _poll_peak_rss(stop_evt: threading.Event, pid: int, interval: float = 0.01) -> float:
    """Poll RSS of pid (+ children) until stopped; return peak MiB."""
    peak = 0.0
    if psutil is None:
        return peak
    try:
        p = psutil.Process(pid)
    except psutil.Error:
        return peak
    while not stop_evt.is_set():
        rss = 0
        try:
            rss = p.memory_info().rss
            for c in p.children(recursive=True):
                try:
                    rss += c.memory_info().rss
                except psutil.Error:
                    pass
        except psutil.Error:
            break
        if rss > peak:
            peak = rss
        stop_evt.wait(interval)
    # one last sample attempt
    try:
        rss = p.memory_info().rss
        peak = max(peak, rss)
    except psutil.Error:
        pass
    return peak / (1024 * 1024)

def _kill_tree(proc: subprocess.Popen) -> None:
    if psutil is not None:
        try:
            p = psutil.Process(proc.pid)
            for child in p.children(recursive=True):
                try:
                    child.kill()
                except psutil.Error:
                    pass
            p.kill()
        except psutil.Error:
            pass
    try:
        proc.kill()
    except OSError:
        pass

def run_measured(cmd, cwd=None, timeout=None, env=None, capture=True):
    """Run cmd; measure wall time and peak RSS (tree). Returns dict."""
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        cmd, cwd=cwd, env=env,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.PIPE if capture else subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    stop = threading.Event()
    peak_box = {"v": 0.0}
    poller = threading.Thread(
        target=lambda: peak_box.update(v=_poll_peak_rss(stop, proc.pid)), daemon=True
    )
    poller.start()
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(proc)
        out, err = proc.communicate()
    stop.set()
    poller.join(timeout=5)
    dt = time.perf_counter() - t0
    return {
        "seconds": dt,
        "peak_rss_mib": round(peak_box["v"], 3),
        "rc": proc.returncode,
        "timed_out": timed_out,
        "stdout": (out or b"").decode("utf-8", "replace"),
        "stderr": (err or b"").decode("utf-8", "replace"),
    }

def count_csv_rows(path: Path) -> int:
    n = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for _ in fh:
                n += 1
    except OSError:
        return 0
    return max(n - 1, 0)  # minus header

# ---------------------------------------------------------------------------
# RSS time series (RQ6): same sampling as run_measured, every 50 ms, kept as a series.
# ---------------------------------------------------------------------------
def run_with_series(cmd, cwd: Path, timeout: float, interval: float = 0.05) -> dict:
    """Run cmd with stdout/stderr in cwd/*.log; sample tree RSS into a time series."""
    cwd.mkdir(parents=True, exist_ok=True)
    series = []
    t0 = time.perf_counter()
    peak = 0
    timed_out = False
    with open(cwd / "stdout.log", "wb") as so, open(cwd / "stderr.log", "wb") as se:
        p = subprocess.Popen(cmd, cwd=str(cwd), stdout=so, stderr=se,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        proc = psutil.Process(p.pid)
        while p.poll() is None:
            try:
                rss = proc.memory_info().rss + sum(c.memory_info().rss for c in proc.children(True))
                peak = max(peak, rss)
                series.append((round(time.perf_counter() - t0, 3), rss // 2**20))
            except psutil.Error:
                pass
            if time.perf_counter() - t0 > timeout:
                timed_out = True
                _kill_tree(p)
                p.wait()
                break
            time.sleep(interval)
    return {"rc": p.returncode, "elapsed_s": round(time.perf_counter() - t0, 3),
            "peak_rss_mib": round(peak / 2**20, 1), "timed_out": timed_out,
            "series": series[:: max(1, len(series) // 600)],
            "stdout": (cwd / "stdout.log").read_text("utf-8", "replace"),
            "stderr": (cwd / "stderr.log").read_text("utf-8", "replace")}


# ---------------------------------------------------------------------------
# Engine command lines (identical flags to the measured runs).
# ---------------------------------------------------------------------------
def rust_cmd(binary: Path, pcap: Path, out_dir: Path, *extra: str) -> list[str]:
    return [str(binary), "-r", str(pcap), "-o", str(out_dir), "--format", "csv", "--threads", "1",
            "--min-packets", "2", "--flow-timeout", "120000000", "--activity-timeout", "5000000",
            *extra]


def java_cmd(pcap: Path, out_dir: Path, gc_log: Path | None = None) -> list[str]:
    cmd = [java_exe(), "-Xms256m", "-Xmx4g", "-XX:+UseG1GC"]
    if gc_log is not None:
        cmd.append(f"-Xlog:gc*:file={gc_log.as_posix()}:time,uptime,level,tags:filecount=0")
    return cmd + [f"-Djava.library.path={JNETPCAP_DIR}", "-cp", str(JAVA_JAR),
                  "cic.cs.unb.ca.ifm.Cmd", str(pcap), str(out_dir)]


def driver_cmd(mode: str, pcap: Path, out_csv: Path) -> list[str]:
    """Python engines run through `evaluate.py _driver <mode>` in their own process."""
    return [sys.executable, "-u", str(EVAL_DIR / "evaluate.py"), "_driver", mode, str(pcap), str(out_csv)]


# ---------------------------------------------------------------------------
# Python engine drivers (executed in a child process via `evaluate.py _driver`).
# ---------------------------------------------------------------------------
def driver_cicflowmeter_sniffer(pcap: str, out: str) -> int:
    """RQ1-RQ4 driver: the package CLI path (`cicflowmeter -f <pcap> -c <csv>`) without the
    BPF pre-filter, which scapy implements with an external tcpdump that Windows lacks;
    FlowSession itself discards every non-TCP/UDP packet, so the flow set is unchanged."""
    import scapy.all  # noqa: F401  (registers Ether/IP/TCP/UDP)
    from scapy.sendrecv import AsyncSniffer
    from cicflowmeter.flow_session import FlowSession

    setattr(FlowSession, "output_mode", "csv")
    setattr(FlowSession, "output", out)
    setattr(FlowSession, "fields", None)
    setattr(FlowSession, "verbose", False)
    sess = FlowSession()
    sniffer = AsyncSniffer(offline=pcap, filter=None, prn=None, session=sess, store=False)
    sniffer.start()
    sniffer.join()
    # AsyncSniffer never calls the legacy toPacketList() hook: flush open flows explicitly.
    sess.garbage_collect(None)
    try:
        del sess.output_writer  # closes the CSV file
    except Exception:
        pass
    return 0


def driver_cicflowmeter_loop(pcap: str, out: str) -> int:
    """RQ5/RQ6 driver: the package's own per-packet loop (`except Exception: continue`),
    additionally counting the exceptions that loop swallows. Exceptions outside the loop
    (reader, flush) are not caught, exactly as in the package."""
    from cicflowmeter.flow_session import FlowSession
    from scapy.all import PcapReader

    if os.path.exists(out):
        os.remove(out)
    FlowSession.output_mode = "csv"
    FlowSession.output = out
    session = FlowSession()
    packets = swallowed = 0
    kinds: dict[str, int] = {}
    with PcapReader(pcap) as reader:
        for pkt in reader:
            packets += 1
            try:
                session.on_packet_received(pkt)
            except Exception as exc:  # the package's own per-packet handling
                swallowed += 1
                kinds[type(exc).__name__] = kinds.get(type(exc).__name__, 0) + 1
    session.garbage_collect(None)
    if getattr(session, "output_writer", None) is not None:
        try:
            session.output_writer.__del__()
        except Exception:
            pass
    print(json.dumps({"packets": packets, "swallowed_exceptions": swallowed, "exception_kinds": kinds}))
    return 0


def driver_nfstream_count(pcap: str, out: str) -> int:
    """RQ1-RQ3 driver: iterate the flows (no CSV), as in the cross-engine harness."""
    from nfstream import NFStreamer

    n = sum(1 for _ in NFStreamer(source=pcap, statistical_analysis=True, n_meters=1))
    print(f"flows={n}", file=sys.stderr)
    return 0


def driver_nfstream_csv(pcap: str, out: str) -> int:
    """RQ5/RQ6 driver: write the flows to CSV so the output can be checked."""
    from nfstream import NFStreamer

    n = NFStreamer(source=pcap, statistical_analysis=True, n_meters=1).to_csv(path=out)
    print(json.dumps({"flows": n}))
    return 0


DRIVERS = {
    "cicflowmeter-sniffer": driver_cicflowmeter_sniffer,
    "cicflowmeter": driver_cicflowmeter_loop,
    "nfstream-count": driver_nfstream_count,
    "nfstream": driver_nfstream_csv,
}
