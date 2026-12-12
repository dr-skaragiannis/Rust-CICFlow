#!/usr/bin/env bash
# Interleaved timing of the paper binary (old) and the fixed binary (new), default mode.
set -u
REPO="/c/Users/bloodraven/Desktop/02_Projects/00. My Projects/OpenCode/Rust-CICFlow"
cd "$REPO" || exit 1
OLD="target/release/cicflowmeter.exe"
NEW="target/verify/release/cicflowmeter.exe"
D="target/verify/ab"
for cap in Friday-WorkingHours Wednesday-workingHours; do
  for rep in 1 2 3; do
    for v in old new; do
      bin=$OLD; [ $v = new ] && bin=$NEW
      rm -rf "$D"; mkdir -p "$D"
      "$bin" -r "datasets/CIC-IDS2017/pcap/$cap.pcap" -o "$D" --format csv --threads 1 --min-packets 2 \
        --flow-timeout 120000000 --activity-timeout 5000000 > /dev/null 2> "$D/stderr.txt"
      echo "AB $cap rep=$rep $v rc=$? $(grep -o 'packets=[0-9]* .*elapsed_ms=[0-9]*' "$D/stderr.txt" | head -1)"
    done
  done
done
echo AB-DONE
