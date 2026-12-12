#!/usr/bin/env python3
"""Single entry point for reproducing the evaluation of the Rust-CICFlow paper.

  python evaluation/evaluate.py setup    [--download] [--build] [--java] [--inputs]
  python evaluation/evaluate.py rq1-3    [--engines ...] [--workloads ...] [--reps N] [--only ...]
  python evaluation/evaluate.py rq4      [--extract] [--compare] [--published-csv DIR]
  python evaluation/evaluate.py rq5      [--prepare] [--corpus] [--fuzz] [--analyze] ...
  python evaluation/evaluate.py rq6      [--prepare] [--run] [--summarize] [--plot]
  python evaluation/evaluate.py impl     [--alloc] [--unsafe]
  python evaluation/evaluate.py figures  [--comparison FILE] [--dos FILE]
  python evaluation/evaluate.py all

Without step flags, a subcommand runs all of its steps. Outputs go to eval-out/ (or $RCF_OUT).
Run `evaluate.py <subcommand> --help` for the options of each step.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402


def cmd_setup(a) -> None:
    import datasets
    every = not (a.download or a.build or a.java or a.inputs)
    if a.build or every:
        datasets.build_rust(live_capture=a.live_capture)
    if a.java or every:
        datasets.build_java(maven=a.maven)
    if a.download or every:
        datasets.download_cicids2017()
    if a.inputs or every:
        if not (common.TEST_DATA / "benchmark_50k.pcap").exists():
            datasets.gen_benchmark_50k()
        if (common.CIC_PCAP / "Friday-WorkingHours.pcap").exists():
            datasets.make_prefixes()


def cmd_rq13(a) -> None:
    import benchmark
    steps = set(a.only or ["engines", "figures", "latency", "scaling", "hash"])
    if "engines" in steps:
        benchmark.run_cross_engine(a.engines, a.workloads, a.reps, resume=not a.fresh)
    if "figures" in steps:
        benchmark.figures_rq1()
    if "latency" in steps:
        benchmark.latency(runs=a.latency_runs)
    if "scaling" in steps:
        benchmark.scaling(packets=a.scaling_packets, max_workers=a.max_workers, reps=a.scaling_reps)
    if "hash" in steps:
        benchmark.hash_backends()


def cmd_rq4(a) -> None:
    import benchmark
    every = not (a.extract or a.compare or a.published_csv)
    if a.extract or every:
        benchmark.fidelity_extract()
    if a.compare or every:
        benchmark.fidelity_compare()
    if a.published_csv:
        benchmark.published_nonfinite(Path(a.published_csv))


def cmd_rq5(a) -> None:
    import datasets
    import robustness
    every = not (a.prepare or a.corpus or a.fuzz or a.analyze or a.replay or a.equivalence)
    if a.prepare or every:
        datasets.make_seeds()
        datasets.mutate_corpus()
    if a.corpus or every:
        robustness.run_corpus(engines=a.engines, workers=a.workers)
    if a.fuzz or every:
        for mode, seconds in (("file", a.file_seconds), ("frame", a.frame_seconds)):
            robustness.fuzz(mode, seconds, a.threads)
    if a.analyze or every:
        paths = a.results or [str(robustness.RQ5 / "corpus" / "results.jsonl")]
        text = robustness.analyze_corpus(paths)
        robustness.RQ5.mkdir(parents=True, exist_ok=True)
        (robustness.RQ5 / "robustness_summary.md").write_text(text + "\n", encoding="utf-8")
    if a.replay:
        binaries = {"hardened": common.RUST_BIN}
        if common.RUST_HEAD:
            binaries = {"before_hardening": common.RUST_HEAD, **binaries}
        robustness.replay_findings(Path(a.replay), binaries)
    if a.equivalence:
        head = common.require(common.RUST_HEAD or Path("RCF_RUST_HEAD"), "set RCF_RUST_HEAD")
        caps = {"friday": common.CIC_PCAP / "Friday-WorkingHours.pcap",
                "wednesday": common.CIC_PCAP / "Wednesday-workingHours.pcap"}
        ref = {k: Path(a.compat_reference) / k / f"{v.name}_Flow.csv" for k, v in caps.items()}
        robustness.check_equivalence(head, caps, ref)


def cmd_rq6(a) -> None:
    import datasets
    import robustness
    every = not (a.prepare or a.run or a.summarize or a.plot)
    if a.prepare or every:
        datasets.gen_attacks()
    if a.run or every:
        robustness.run_dos(scenarios=a.scenarios, engines=a.engines)
    results = Path(a.results) if a.results else robustness.RQ6 / "results.jsonl"
    if a.summarize or every:
        robustness.RQ6.mkdir(parents=True, exist_ok=True)
        (robustness.RQ6 / "dos_summary.md").write_text(robustness.summarize_dos(results) + "\n", encoding="utf-8")
    if a.plot or every:
        robustness.plot_dos(results, "syn_sustained", common.OUT / "figures" / "dos_memory.pdf")


def cmd_impl(a) -> None:
    import robustness
    every = not (a.alloc or a.unsafe)
    if a.alloc or every:
        pcaps = [common.TEST_DATA / "benchmark_50k.pcap"] + [
            common.DATA / "attack" / f"{n}.pcap" for n in ("elephant", "syn_burst", "port_scan")]
        robustness.alloc_probe([p for p in pcaps if p.exists()])
    if a.unsafe or every:
        robustness.unsafe_audit()


def cmd_figures(a) -> None:
    import benchmark
    import robustness
    comparison = Path(a.comparison) if a.comparison else benchmark.RAW / "comparison.json"
    if comparison.exists():
        benchmark.figures_rq1(comparison)
    dos = Path(a.dos) if a.dos else robustness.RQ6 / "results.jsonl"
    if dos.exists():
        robustness.plot_dos(dos, "syn_sustained", common.OUT / "figures" / "dos_memory.pdf")


def cmd_all(a) -> None:
    ns = build_parser()
    for argv in (["setup"], ["rq1-3"], ["rq4"], ["rq5"], ["rq6"], ["impl"], ["figures"]):
        args = ns.parse_args(argv)
        args.func(args)


def cmd_driver(a) -> None:
    raise SystemExit(common.DRIVERS[a.mode](a.pcap, a.out))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="evaluate.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("setup", help="build Rust-CICFlow and Java CICFlowMeter, download and derive inputs")
    s.add_argument("--build", action="store_true", help="cargo build --release (offline-only by default)")
    s.add_argument("--live-capture", action="store_true", help="build with the libpcap/Npcap live-capture feature")
    s.add_argument("--java", action="store_true", help="clone and build Java CICFlowMeter at commit 98a5eba")
    s.add_argument("--maven", default="mvn", help="Maven executable")
    s.add_argument("--download", action="store_true", help="download the CIC-IDS2017 Friday and Wednesday captures")
    s.add_argument("--inputs", action="store_true", help="synthetic 50k trace and 500k-packet prefixes")
    s.set_defaults(func=cmd_setup)

    s = sub.add_parser("rq1-3", help="throughput, memory, latency, multi-core scaling, hash back-ends")
    s.add_argument("--only", nargs="+", choices=["engines", "figures", "latency", "scaling", "hash"])
    s.add_argument("--engines", nargs="+", choices=["rust", "java", "nfstream", "cicflowmeter"])
    s.add_argument("--workloads", nargs="+", choices=["sample_43", "real_402", "synthetic_50k", "friday_prefix",
                                                      "wednesday_prefix", "friday", "wednesday"])
    s.add_argument("--reps", type=int, default=0, help="override repetitions (default 3/1/5 small/prefix/full)")
    s.add_argument("--fresh", action="store_true", help="ignore runs already recorded")
    s.add_argument("--latency-runs", type=int, default=3)
    s.add_argument("--scaling-packets", type=int, default=2_000_000)
    s.add_argument("--max-workers", type=int, default=16)
    s.add_argument("--scaling-reps", type=int, default=5)
    s.set_defaults(func=cmd_rq13)

    s = sub.add_parser("rq4", help="fidelity to Java CICFlowMeter: concordance, NMAE, flow population")
    s.add_argument("--extract", action="store_true", help="run Java, Rust --compat and Rust default on full captures")
    s.add_argument("--compare", action="store_true", help="pair records and compare feature by feature")
    s.add_argument("--published-csv", metavar="DIR",
                   help="count non-finite rates in the official MachineLearningCSV files")
    s.set_defaults(func=cmd_rq4)

    s = sub.add_parser("rq5", help="malformed input: corrupted-capture corpus and fuzzing")
    s.add_argument("--prepare", action="store_true", help="build the seeds and the 480-file corpus")
    s.add_argument("--corpus", action="store_true", help="run every engine on every corrupted capture")
    s.add_argument("--engines", nargs="+", choices=["java", "python", "nfstream", "rust", "rust_head"])
    s.add_argument("--workers", type=int, default=4)
    s.add_argument("--fuzz", action="store_true", help="file and frame fuzzing campaigns")
    s.add_argument("--file-seconds", type=int, default=1800)
    s.add_argument("--frame-seconds", type=int, default=600)
    s.add_argument("--threads", type=int, default=14)
    s.add_argument("--analyze", action="store_true", help="classify outcomes per engine and defect class")
    s.add_argument("--results", nargs="+", help="results.jsonl files to analyse (default: this run)")
    s.add_argument("--replay", metavar="FINDINGS_DIR", help="replay fuzzer reproducers through release binaries")
    s.add_argument("--equivalence", action="store_true",
                   help="hardened vs RCF_RUST_HEAD on the full captures (needs --compat-reference)")
    s.add_argument("--compat-reference", default=str(common.OUT / "rq4"),
                   help="folder with <capture>/<pcap>_Flow.csv of the measured --compat build")
    s.set_defaults(func=cmd_rq5)

    s = sub.add_parser("rq6", help="state exhaustion: SYN floods, port scan, elephant and mice flows")
    s.add_argument("--prepare", action="store_true", help="generate the five attack captures (about 13 GB)")
    s.add_argument("--run", action="store_true", help="run every engine on every attack capture")
    s.add_argument("--scenarios", nargs="+", choices=["syn_burst", "syn_sustained", "port_scan",
                                                      "elephant_mice", "elephant"])
    s.add_argument("--engines", nargs="+", choices=["rust", "rust_cap", "rust_head", "nfstream", "java", "python"])
    s.add_argument("--summarize", action="store_true", help="median peak RSS, time and records per engine")
    s.add_argument("--plot", action="store_true", help="memory-over-time figure (sustained SYN flood)")
    s.add_argument("--results", help="results.jsonl to summarise/plot (default: this run)")
    s.set_defaults(func=cmd_rq6)

    s = sub.add_parser("impl", help="allocation probe and unsafe-code inventory (Section 4)")
    s.add_argument("--alloc", action="store_true")
    s.add_argument("--unsafe", action="store_true")
    s.set_defaults(func=cmd_impl)

    s = sub.add_parser("figures", help="regenerate tables and figures from recorded results")
    s.add_argument("--comparison", help="RQ1/RQ2 comparison.json (default: this run)")
    s.add_argument("--dos", help="RQ6 results.jsonl (default: this run)")
    s.set_defaults(func=cmd_figures)

    s = sub.add_parser("all", help="setup, rq1-3, rq4, rq5, rq6, impl and figures in sequence (days)")
    s.set_defaults(func=cmd_all)

    s = sub.add_parser("_driver")  # internal: Python engines in their own process
    s.add_argument("mode", choices=sorted(common.DRIVERS))
    s.add_argument("pcap")
    s.add_argument("out")
    s.set_defaults(func=cmd_driver)
    return p


def main() -> int:
    args = build_parser().parse_args()
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
