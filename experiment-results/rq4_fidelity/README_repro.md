# Reproducing the Java-vs-Rust comparison (paper §4.7, Table 8, Fig. 10)

This folder contains the artefacts behind the feature-agreement numbers reported in
Section 4.7 of the manuscript.  Everything here was produced on 22 October 2026 with the
release binary built from commit `fecd1c4` and the Java CSVs from the September campaign.

## What is measured

Java CICFlowMeter v4.0 output versus Rust-CICFlow `--compat` output on the two
CIC-IDS2017 enterprise captures, paired flow by flow on the canonical bidirectional
five-tuple and start time (the two writers differ by a constant 3-hour timestamp offset).

| | Friday | Wednesday |
|---|---:|---:|
| Java flow records | 695,256 | 777,036 |
| Rust `--compat` records | 753,238 | 868,519 |
| Rust default records | 573,290 | 606,299 |
| Matched pairs | 595,683 | 427,236 |
| Features exact on every pair (of 76) | 6 | 6 |
| Features concordant (`r > 0.999`) | 38 | 27 |
| Feature *values* bitwise identical | 95.03 % | 91.68 % |
| Mean per-feature Pearson `r` | 0.9706 | 0.9491 |

## Commands

```powershell
# 1. Extract with the compatibility FSM (single-threaded, one run per capture)
target\release\cicflowmeter.exe -r datasets\CIC-IDS2017\pcap\Friday-WorkingHours.pcap `
    -o repro\compat\friday --compat --threads 1 --format csv -q
target\release\cicflowmeter.exe -r datasets\CIC-IDS2017\pcap\Wednesday-workingHours.pcap `
    -o repro\compat\wednesday --compat --threads 1 --format csv -q

# 2. Extract with the default (symmetric) FSM, for the flow-count comparison
target\release\cicflowmeter.exe -r datasets\CIC-IDS2017\pcap\Friday-WorkingHours.pcap `
    -o repro\default\friday --threads 1 --format csv -q
target\release\cicflowmeter.exe -r datasets\CIC-IDS2017\pcap\Wednesday-workingHours.pcap `
    -o repro\default\wednesday --threads 1 --format csv -q

# 3. Compare against the Java reference
python scripts\compare_outputs.py `
    experiments\20260925-133053_Bloodraven_Java_Rust_W4_W5\datasets\Friday-WorkingHours\java\Friday-WorkingHours.pcap_Flow.csv `
    repro\compat\friday\Friday-WorkingHours.pcap_Flow.csv `
    --json-output repro\compat\friday_parity.json --feature-output repro\compat\friday_features.csv

python scripts\compare_outputs.py `
    experiments\20260925-133053_Bloodraven_Java_Rust_W4_W5\datasets\Wednesday-workingHours\java\Wednesday-workingHours.pcap_Flow.csv `
    repro\compat\wednesday\Wednesday-workingHours.pcap_Flow.csv `
    --json-output repro\compat\wednesday_parity.json --feature-output repro\compat\wednesday_features.csv

# 4. Aggregate to feature groups (drives Fig. 10)
python scripts\aggregate_concordance.py
```

Runtime: about 35 s (Friday) and 45 s (Wednesday) per extraction on the 16-thread host;
the two comparisons take a few minutes each.

## Files

| File | Content |
|---|---|
| `compat/{friday,wednesday}_parity.json` | Headline counts: flows, matches, exact/concordant/discrepant features, cell-level exactness, mean `r` |
| `compat/{friday,wednesday}_features.csv` | Per-feature `n`, `mae`, `max_diff`, `pearson`, `exact_flow_rate`, `status` (76 rows) |
| `compat/concordance_groups.csv` | Per-group aggregation used by Fig. 10 |
| `compat/concordance_summary.json` | Totals quoted in the paper |

## Two caveats a reader should know

1. The comparison requires `--compat`.  Without it the two engines disagree on flow
   *boundaries* (573 k vs 695 k records on Friday), so most keys do not pair up at all.
2. `--compat` reproduces the single-FIN teardown rule but not the entire flow population:
   it emits 8.3 % (Friday) and 11.8 % (Wednesday) more records than Java, and 99,573 /
   349,800 Java keys have no Rust partner.  The residual difference is visible in the
   unmatched counts above and is reported in the paper.

## Why there is no per-engine ML table

The official `MachineLearningCSV` labels carry no flow identifier (no five-tuple, no
timestamp), so labelled rows cannot be joined to engine output without re-deriving the
labels from the PCAPs.  Section 4.8 therefore reports the labelled-corpus baseline only and
states explicitly that model-level cross-engine invariance is not claimed.
