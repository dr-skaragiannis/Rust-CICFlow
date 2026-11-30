#!/usr/bin/env bash
# Server-scale (multi-core) measurement campaign for Rust-CICFlow.
#
# Every number reported from this campaign must be recomputable from the raw
# files this script writes. Nothing here is typed in by hand: each tool's own
# output is saved unmodified, every input and output is hashed, and the final
# tables are derived by summarize_server_campaign.py from those raw files.
#
# Usage (from the repository root, on the Linux server):
#   PCAP_DIR=/data/pcaps JAVA_JAR=/opt/cic/CICFlowMeter.jar JNETPCAP_DIR=/opt/cic/jnetpcap \
#   PYTHON=/opt/venv/bin/python scripts/server_campaign/run_server_campaign.sh
#
# Optional environment:
#   REPS=6 NFS_REPS=5            timed repetitions per engine and capture
#   TIMEOUT_S=7200               wall-clock budget per run
#   PY_MEM_LIMIT=8G              run Python cicflowmeter under a cgroup memory limit (systemd-run)
#   JAVA_HEAP="-Xms256m -Xmx4g"  JVM heap flags (keep identical to the workstation campaign)
#   BENCH_PACKETS=10000000 BENCH_FLOWS=200000 BENCH_REPS=5 MAX_WORKERS=<nproc>
#   NUMA_PREFIX="numactl --interleave=all"   prefix for the sharded benchmark
#   ALLOW_DIRTY=1                allow a dirty git tree (the diff is archived)
#   SKIP_PYTHON=1 SKIP_NFSTREAM=1 SKIP_PERF=1

set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
HERE="$ROOT/scripts/server_campaign"
HELPERS="$ROOT/paper-20-Oct/compare/scripts"

: "${PCAP_DIR:?set PCAP_DIR}"
: "${JAVA_JAR:?set JAVA_JAR}"
: "${JNETPCAP_DIR:?set JNETPCAP_DIR}"
PYTHON="${PYTHON:-python3}"
REPS="${REPS:-6}"
NFS_REPS="${NFS_REPS:-5}"
TIMEOUT_S="${TIMEOUT_S:-7200}"
JAVA_HEAP="${JAVA_HEAP:--Xms256m -Xmx4g}"
BENCH_PACKETS="${BENCH_PACKETS:-10000000}"
BENCH_FLOWS="${BENCH_FLOWS:-200000}"
BENCH_REPS="${BENCH_REPS:-5}"
MAX_WORKERS="${MAX_WORKERS:-$(nproc)}"
NUMA_PREFIX="${NUMA_PREFIX:-}"

# Same seven workloads as the workstation campaign. The two 500k-packet
# prefixes are cut from the full captures below (same tool as on the workstation).
CAPTURES=(sample_traffic.pcap real_traffic.pcap benchmark_50k.pcap
          Friday-WorkingHours_prefix500k.pcap Wednesday-workingHours_prefix500k.pcap
          Friday-WorkingHours.pcap Wednesday-workingHours.pcap)

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$ROOT/experiments/${STAMP}_server_$(hostname -s)"
mkdir -p "$OUT"/{env,inputs,runs,latency,perf,sharded,hash_ablation}
exec > >(tee -a "$OUT/campaign.log") 2>&1
echo "campaign start (UTC): $(date -u --iso-8601=seconds)"

for base in Friday-WorkingHours Wednesday-workingHours; do
    if [[ ! -f "$PCAP_DIR/${base}_prefix500k.pcap" ]]; then
        "$PYTHON" "$HELPERS/_make_prefix.py" "$PCAP_DIR/$base.pcap" \
            "$PCAP_DIR/${base}_prefix500k.pcap" 500000
    fi
done

# ---------------------------------------------------------------------------
# 1. Provenance: exact code, build and machine
# ---------------------------------------------------------------------------
git rev-parse HEAD > "$OUT/env/git_commit.txt"
git status --porcelain > "$OUT/env/git_status.txt"
git diff HEAD > "$OUT/env/git_diff.patch"
if [[ -s "$OUT/env/git_status.txt" && "${ALLOW_DIRTY:-0}" != "1" ]]; then
    echo "git tree is dirty; commit first or set ALLOW_DIRTY=1 (diff is archived)" >&2
    exit 1
fi

cargo build --release --locked
cargo bench --bench sharded_bench --no-run --locked
BIN="$ROOT/target/release/cicflowmeter"
sha256sum "$BIN" Cargo.lock > "$OUT/env/build_sha256.txt"
sha256sum "$JAVA_JAR" > "$OUT/env/java_jar_sha256.txt"

{ rustc -vV; cargo -V; } > "$OUT/env/rust_toolchain.txt"
java -version > "$OUT/env/java_version.txt" 2>&1
"$PYTHON" -VV > "$OUT/env/python_version.txt" 2>&1
"$PYTHON" -m pip freeze > "$OUT/env/pip_freeze.txt" 2>&1 || true
lscpu > "$OUT/env/lscpu.txt"
numactl --hardware > "$OUT/env/numactl.txt" 2>&1 || true
uname -a > "$OUT/env/uname.txt"
cat /etc/os-release > "$OUT/env/os_release.txt"
cat /proc/meminfo > "$OUT/env/meminfo.txt"
cat /proc/cmdline > "$OUT/env/kernel_cmdline.txt"
{ for f in /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor \
           /sys/devices/system/cpu/cpu0/cpufreq/scaling_driver \
           /sys/devices/system/cpu/cpufreq/boost \
           /sys/devices/system/cpu/smt/control; do
      [[ -r "$f" ]] && echo "$f: $(cat "$f")"
  done; } > "$OUT/env/cpu_policy.txt"
lsblk -o NAME,FSTYPE,SIZE,MOUNTPOINT,MODEL,TRAN > "$OUT/env/lsblk.txt" 2>&1 || true
findmnt -T "$PCAP_DIR" > "$OUT/env/pcap_mount.txt" 2>&1 || true
cp "$0" "$OUT/env/run_server_campaign.sh"

# ---------------------------------------------------------------------------
# 2. Inputs: hashes and packet counts of every capture
# ---------------------------------------------------------------------------
for cap in "${CAPTURES[@]}"; do
    [[ -f "$PCAP_DIR/$cap" ]] || { echo "missing capture $PCAP_DIR/$cap" >&2; exit 1; }
    sha256sum "$PCAP_DIR/$cap" >> "$OUT/inputs/sha256.txt"
    stat -c '%n %s' "$PCAP_DIR/$cap" >> "$OUT/inputs/sizes.txt"
    if command -v capinfos >/dev/null; then capinfos -c -M "$PCAP_DIR/$cap" >> "$OUT/inputs/capinfos.txt"; fi
done
# The CIC-IDS2017 captures must match the hashes pinned by the download script.
"$PYTHON" - "$OUT/inputs/sha256.txt" "$ROOT/scripts/download_cicids2017.py" <<'PY' | tee "$OUT/inputs/pinned_check.txt"
import re, sys, pathlib
try:
    pinned_src = open(sys.argv[2], encoding="utf-8", errors="replace").read()
except OSError as e:
    # Fail closed: an unreadable pin file must not look like a passed check.
    print("cannot read pinned hashes from", sys.argv[2], "->", e)
    sys.exit(1)
got = {pathlib.Path(p.strip()).name: h for h, p in (l.split(None, 1) for l in open(sys.argv[1]) if l.strip())}
pinned = dict(re.findall(r'"name":\s*"([^"]+)".*?"sha256":\s*"([0-9a-f]{64})"', pinned_src, re.S))
missing = [n for n in pinned if n not in got]
bad = [n for n, h in pinned.items() if n in got and got[n] != h]
print("pinned captures checked:", sorted(n for n in pinned if n in got))
if not pinned:
    # The historical bug printed "pinned captures checked: []" and passed;
    # zero parsed pins means the check verified nothing.
    print("no pinned SHA-256 entries parsed from", sys.argv[2])
    sys.exit(1)
if missing or bad:
    print("MISSING:", *missing, "| MISMATCH:", *bad)
    sys.exit(1)
# Distinct workloads must be distinct files.
if len(set(got.values())) != len(got):
    print("DUPLICATE inputs: several capture names have the same content")
    sys.exit(1)
print("all pinned hashes match; all inputs distinct")
PY

# ---------------------------------------------------------------------------
# 3. End-to-end runs: wall time, peak RSS, exit status, output hashes
# ---------------------------------------------------------------------------
# One untimed read so every engine starts from the same (warm) page cache.
for cap in "${CAPTURES[@]}"; do cat "$PCAP_DIR/$cap" > /dev/null; done

run_one() {  # engine capture rep
    local engine="$1" cap="$2" rep="$3"
    local dir="$OUT/runs/$engine/${cap%.pcap}/rep$rep"
    mkdir -p "$dir/out"
    local cmd=()
    case "$engine" in
        rust)   cmd=("$BIN" -r "$PCAP_DIR/$cap" -o "$dir/out" --format csv --threads 1
                     --min-packets 2 --flow-timeout 120000000 --activity-timeout 5000000) ;;
        java)   cmd=(java $JAVA_HEAP -XX:+UseG1GC
                     "-Xlog:gc*:file=$dir/gc.log:time,uptime,level,tags:filecount=0"
                     "-Djava.library.path=$JNETPCAP_DIR" -cp "$JAVA_JAR"
                     cic.cs.unb.ca.ifm.Cmd "$PCAP_DIR/$cap" "$dir/out") ;;
        nfstream) cmd=("$PYTHON" "$HELPERS/_nfstream_helper.py" "$PCAP_DIR/$cap") ;;
        python) cmd=("$PYTHON" "$HELPERS/_cicflowmeter_helper.py" "$PCAP_DIR/$cap" "$dir/out/flows.csv")
                if [[ -n "${PY_MEM_LIMIT:-}" ]]; then
                    cmd=(systemd-run --user --scope -q -p "MemoryMax=$PY_MEM_LIMIT" -p MemorySwapMax=0 "${cmd[@]}")
                fi ;;
    esac
    printf '%q ' "${cmd[@]}" > "$dir/command.txt"
    date -u --iso-8601=ns > "$dir/start_utc.txt"
    set +e
    /usr/bin/time -v -o "$dir/time_v.txt" timeout "$TIMEOUT_S" "${cmd[@]}" \
        > "$dir/stdout.txt" 2> "$dir/stderr.txt"
    echo $? > "$dir/exit_code.txt"
    set -e
    date -u --iso-8601=ns > "$dir/end_utc.txt"
    if [[ "$engine" == python ]]; then
        { dmesg 2>/dev/null || journalctl -k -n 50 --no-pager 2>/dev/null || true; } | tail -n 50 > "$dir/kernel_tail.txt"
    fi
    find "$dir/out" -type f -name '*.csv' -exec sha256sum {} + > "$dir/output_sha256.txt" || true
}

ENGINES=(rust java)
[[ "${SKIP_NFSTREAM:-0}" == 1 ]] || ENGINES+=(nfstream)
[[ "${SKIP_PYTHON:-0}" == 1 ]] || ENGINES+=(python)

for cap in "${CAPTURES[@]}"; do
    for ((rep = 1; rep <= REPS; rep++)); do
        # Rotate the engine order per repetition so no engine always runs first.
        n=${#ENGINES[@]}
        for ((j = 0; j < n; j++)); do
            engine="${ENGINES[$(((j + rep) % n))]}"
            if [[ "$engine" == nfstream && $rep -gt $NFS_REPS ]]; then continue; fi
            echo "run $engine $cap rep $rep"
            run_one "$engine" "$cap" "$rep"
            # Output trees of the full captures are large; keep hashes, drop all but rep 1.
            if [[ $rep -gt 1 ]]; then rm -rf "$OUT/runs/$engine/${cap%.pcap}/rep$rep/out"; fi
        done
    done
done

# ---------------------------------------------------------------------------
# 4. Per-packet latency of Rust-CICFlow (built-in probe, raw summary lines)
# ---------------------------------------------------------------------------
for cap in Friday-WorkingHours.pcap Wednesday-workingHours.pcap; do
    for rep in 1 2 3; do
        d="$OUT/latency/${cap%.pcap}/rep$rep"; mkdir -p "$d/out"
        "$BIN" -r "$PCAP_DIR/$cap" -o "$d/out" --threads 1 --latency-profile \
            > "$d/stdout.txt" 2> "$d/stderr.txt"
        rm -rf "$d/out"
    done
done

# ---------------------------------------------------------------------------
# 5. Hardware counters (perf stat, raw output)
# ---------------------------------------------------------------------------
if [[ "${SKIP_PERF:-0}" != 1 ]] && command -v perf >/dev/null; then
    EVENTS=cycles,instructions,L1-dcache-loads,L1-dcache-load-misses,LLC-loads,LLC-load-misses,branches,branch-misses
    cap=Friday-WorkingHours.pcap
    for rep in 1 2 3; do
        d="$OUT/perf/rep$rep"; mkdir -p "$d/rust_out" "$d/java_out"
        perf stat -e "$EVENTS" -o "$d/perf_rust.txt" -- \
            "$BIN" -r "$PCAP_DIR/$cap" -o "$d/rust_out" --threads 1 > /dev/null 2>&1
        perf stat -e "$EVENTS" -o "$d/perf_java.txt" -- \
            java $JAVA_HEAP -XX:+UseG1GC "-Djava.library.path=$JNETPCAP_DIR" -cp "$JAVA_JAR" \
            cic.cs.unb.ca.ifm.Cmd "$PCAP_DIR/$cap" "$d/java_out" > /dev/null 2>&1
        rm -rf "$d/rust_out" "$d/java_out"
    done
fi

# ---------------------------------------------------------------------------
# 6. Sharded multi-core sweep (in-memory synthetic stream), per hash back-end
# ---------------------------------------------------------------------------
for hb in ahash siphash fxhash; do
    $NUMA_PREFIX cargo bench --bench sharded_bench --locked -- \
        --packets "$BENCH_PACKETS" --flows "$BENCH_FLOWS" --max-workers "$MAX_WORKERS" \
        --reps "$BENCH_REPS" --hash-backend "$hb" \
        > "$OUT/sharded/sweep_$hb.csv" 2> "$OUT/sharded/sweep_$hb.stderr.txt"
done

# End-to-end hash back-end ablation on a real capture (single thread).
for hb in ahash siphash fxhash; do
    for rep in 1 2 3; do
        d="$OUT/hash_ablation/$hb/rep$rep"; mkdir -p "$d/out"
        /usr/bin/time -v -o "$d/time_v.txt" "$BIN" -r "$PCAP_DIR/Friday-WorkingHours.pcap" \
            -o "$d/out" --threads 1 --hash-backend "$hb" > "$d/stdout.txt" 2> "$d/stderr.txt"
        find "$d/out" -name '*.csv' -exec sh -c 'sort "$1" | sha256sum' _ {} \; > "$d/sorted_rows_sha256.txt"
        rm -rf "$d/out"
    done
done

# ---------------------------------------------------------------------------
# 7. Derive tables from the raw files, then seal the campaign
# ---------------------------------------------------------------------------
echo "campaign end (UTC): $(date -u --iso-8601=seconds)"
"$PYTHON" "$HERE/summarize_server_campaign.py" "$OUT"
(cd "$OUT" && find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256)
tar -C "$(dirname "$OUT")" -czf "$OUT.tar.gz" "$(basename "$OUT")"
sha256sum "$OUT.tar.gz" | tee "$OUT.tar.gz.sha256"
echo "done: $OUT"
