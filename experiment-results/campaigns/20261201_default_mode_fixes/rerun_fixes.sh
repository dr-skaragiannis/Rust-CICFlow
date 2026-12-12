#!/usr/bin/env bash
# Old (paper) binary vs fixed binary on every workload of Table 4, both modes.
set -u
REPO="/c/Users/bloodraven/Desktop/02_Projects/00. My Projects/OpenCode/Rust-CICFlow"
cd "$REPO" || exit 1
OUT="target/verify/fix"
mkdir -p "$OUT"
cargo build --release --locked --no-default-features --target-dir target/verify --bin cicflowmeter > "$OUT/build.log" 2>&1 || { echo BUILD-FAILED; tail -20 "$OUT/build.log"; exit 1; }
OLD="target/release/cicflowmeter.exe"
NEW="target/verify/release/cicflowmeter.exe"
sha256sum "$OLD" "$NEW"
declare -A W=(
  [cic_sample]="tests/data/sample_traffic.pcap"
  [real_mixed]="tests/data/real_traffic.pcap"
  [synthetic_50k]="tests/data/benchmark_50k.pcap"
  [friday_prefix]="paper-20-Oct/compare/raw/prefix/Friday-WorkingHours_prefix500k.pcap"
  [wednesday_prefix]="paper-20-Oct/compare/raw/prefix/Wednesday-workingHours_prefix500k.pcap"
  [friday_full]="datasets/CIC-IDS2017/pcap/Friday-WorkingHours.pcap"
  [wednesday_full]="datasets/CIC-IDS2017/pcap/Wednesday-workingHours.pcap"
)
for w in cic_sample real_mixed synthetic_50k friday_prefix wednesday_prefix friday_full wednesday_full; do
  cap="${W[$w]}"
  for mode in default compat; do
    extra=""; [ $mode = compat ] && extra="--compat"
    for v in old new; do
      bin=$OLD; [ $v = new ] && bin=$NEW
      d="$OUT/$w/$mode/$v"; rm -rf "$d"; mkdir -p "$d"
      "$bin" -r "$cap" -o "$d" --format csv --threads 1 --min-packets 2 \
        --flow-timeout 120000000 --activity-timeout 5000000 $extra > "$d/stdout.txt" 2> "$d/stderr.txt"
      rc=$?
      f=$(ls "$d"/*.csv | head -1)
      tail -n +2 "$f" | sort | sha256sum | cut -c1-64 > "$d/sorted_rows.sha256"
      echo "$w $mode $v rc=$rc rows=$(($(wc -l < "$f") - 1)) $(grep -o 'elapsed_ms=[0-9]*' "$d/stderr.txt" | head -1) sha=$(cut -c1-12 "$d/sorted_rows.sha256")"
    done
    if cmp -s "$OUT/$w/$mode/old/sorted_rows.sha256" "$OUT/$w/$mode/new/sorted_rows.sha256"; then echo "  $w $mode SAME"; else echo "  $w $mode DIFFERS"; fi
  done
done
echo ALL-DONE
