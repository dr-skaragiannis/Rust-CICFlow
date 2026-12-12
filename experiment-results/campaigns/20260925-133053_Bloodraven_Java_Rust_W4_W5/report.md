# Java CICFlowMeter vs Rust-CICFlow: W4/W5 End-to-End Evaluation

**Run:** `20260925-133053_Bloodraven_Java_Rust_W4_W5`  
**Timestamp:** 2026-09-25T13:30:54  
**Host:** Bloodraven  
**Repetitions:** 3  

## Verdict

- **Friday-WorkingHours.pcap:** executed end-to-end. Java emitted 695,256 flows; Rust emitted 573,330; 516,254 matched. Features with zero differing matched cells: 7/76 (9.21%); exact numeric cells: 88.42%.
- **Wednesday-workingHours.pcap:** executed end-to-end. Java emitted 777,036 flows; Rust emitted 606,305; 387,242 matched. Features with zero differing matched cells: 5/76 (6.58%); exact numeric cells: 87.18%.
- Fresh induced Python memory-limit run: `experiments/20260925-140000_Bloodraven_Python_Memory_Limit_Friday`.
- The legacy W4/W5 runtime, memory, and Java-parity values are replaced by the local measurements below; the historical EPYC values remain historical only.

## Provenance

| Attribute | Value |
|---|---|
| Rust source commit | fecd1c46ea9c3a2f5d6b3c7b4143a05a19a41bea |
| Rust working tree | M scripts/compare_outputs.py<br>?? experiments/20260924-195007_Local_Computer/<br>?? scripts/download_cicids2017.py<br>?? scripts/run_java_rust_experiments.py |
| Rust binary SHA-256 | dd3ad4c74c7f24092c5922622cd564a21b6f28138e1b31658d17225852ecfa2d |
| Java reference commit | 98a5ebad0df579cc8b43eedd3421b3ae87699901 |
| Java reference status | ?? logs/<br>?? target/ |
| Java JAR SHA-256 | 116ee8e754e0d74a52c3f629574986ecabb0531d70d56784e762206c8104da64 |
| jNetPcap DLL SHA-256 | 4288ee5676042e0cf7183af37b843fc3323c8a02d3b46bc9ce62a9ceceaf294a |
| JDK | openjdk version "11.0.32.1" 2026-08-18 |
| Maven | Apache Maven 3.9.16 (2bdd9fddda4b155ebf8000e807eb73fd829a51d5) |
| Python | 3.11.9 |
| Rust | cargo 1.98.0 (797e8a9bc 2026-08-05) |
| OS | Windows-10-10.0.22631-SP0 |
| CPU | AMD64 Family 25 Model 68 Stepping 1, AuthenticAMD |
| Logical CPUs | 16 |
| RAM | 39.23 GiB |

## Inputs

| Dataset | Bytes | Packets | SHA-256 | Expected hash |
|---|---|---|---|---|
| Friday-WorkingHours.pcap | 8839309056 | 9997874 | beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0 | beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0 |
| Wednesday-workingHours.pcap | 13420789612 | 13788878 | cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186 | cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186 |

## Methodology

- Java: Temurin JDK 11, explicit `-Xms256m -Xmx4g -XX:+UseG1GC`, bundled jNetPcap 1.4.1, and Npcap WinPcap-compatible mode **True**.
- Rust: release binary, one file-processing thread, flow timeout 120000000 µs, activity timeout 5000000 µs, minimum 2 packets per flow.
- Java/Rust effective settings match the fixed Java Cmd configuration: **True**; Rust compatibility mode: **False**.
- Engine order alternated by repetition to reduce systematic cache-order bias. Timings include process startup, PCAP parsing, aggregation, and CSV output.
- Peak RSS is sampled every 10 ms for the complete process tree. Java GC logs are retained beside each measured run.
- Java and Rust rows are eligible for parity only when canonical bidirectional 5-tuple, first-packet direction, and timezone-normalized start second form a singleton key on both sides. Duplicate or malformed keys are quarantined and excluded from feature metrics rather than paired by potentially divergent tie-breakers.
- All 76 numeric fields are assessed. `EXACT` uses `rtol=1e-9` and `atol=1e-6`; correlation alone is reported as `CONCORDANT`, not exact.

## Table 1: End-to-End Runtime and Throughput

| Dataset | Packets | Bytes | Java time (s) | Java pkts/s | Rust time (s) | Rust pkts/s | Rust/Java |
|---|---|---|---|---|---|---|---|
| Friday-WorkingHours.pcap | 9997874 | 8.23 GiB | 327.992 ± 78.648 | 31,553 | 35.157 ± 2.358 | 285,227 | 9.04x |
| Wednesday-workingHours.pcap | 13788878 | 12.50 GiB | 462.843 ± 22.476 | 29,838 | 58.970 ± 8.738 | 237,587 | 7.96x |

## Table 2: Peak RSS and Flow Counts

| Dataset | Java RSS (MiB) | Rust RSS (MiB) | Java/Rust | Java flows | Rust flows |
|---|---|---|---|---|---|
| Friday-WorkingHours.pcap | 1476.16 | 366.28 | 4.03x | 695256 | 573330 |
| Wednesday-workingHours.pcap | 1445.04 | 381.24 | 3.79x | 777036 | 606305 |

## Packet and Output Accounting

| Dataset | PCAPNG records | Java total | Java valid | Java discarded | Rust total | Rust valid | Java output hash stable | Rust output hash stable | Java parity rep | Rust parity rep |
|---|---|---|---|---|---|---|---|---|---|---|
| Friday-WorkingHours.pcap | 9997874 | 9997874 | 9950766 | 47108 | 9944187 | 9944187 | True | False | 3 | 3 |
| Wednesday-workingHours.pcap | 13788878 | 13788878 | 13741835 | 47043 | 13732433 | 13732433 | True | False | 3 | 3 |

PCAPNG record count includes all link-layer records. Engine totals come from the final measured repetition. Java CSV hashes are stable; Rust CSV hashes vary even though flow counts are stable. Earlier CSVs were overwritten, so no cause is assigned to the Rust byte variation. Parity uses the explicitly listed final repetition.

## Table 6: Java-vs-Rust Numeric Parity by Category

### Friday-WorkingHours.pcap

| Category | Features | Exact | Concordant | Discrepant | Missing | No data | Mean MAE | Max diff | Mean r |
|---|---|---|---|---|---|---|---|---|---|
| Flow Duration & Counts | 3 | 0 | 2 | 1 | 0 | 0 | 262848 | 1.0747e+08 | 0.998127 |
| Total Flow Lengths | 2 | 0 | 2 | 0 | 0 | 0 | 6.66754 | 30660 | 0.999994 |
| Directional Packet-Length Moments | 10 | 0 | 6 | 4 | 0 | 0 | 5.39632 | 2505.21 | 0.998749 |
| Rates & Ratios | 10 | 0 | 3 | 7 | 0 | 0 | 832.167 | 9.58298e+07 | 0.948573 |
| Inter-Arrival Times | 14 | 0 | 7 | 7 | 0 | 0 | 236079 | 1.19725e+08 | 0.991396 |
| TCP Flag Counts | 12 | 7 | 3 | 2 | 0 | 0 | 0.0855892 | 44 | 0.963724 |
| Aggregate Packet-Length Statistics | 5 | 0 | 2 | 3 | 0 | 0 | 63233.5 | 1.12762e+07 | 0.994251 |
| Bulk Transfer Metrics | 6 | 0 | 0 | 6 | 0 | 0 | 159050 | 8.72643e+08 | 0.751685 |
| Subflow Metrics | 4 | 0 | 3 | 1 | 0 | 0 | 266.05 | 931904 | 0.999486 |
| Initial TCP Windows | 2 | 0 | 2 | 0 | 0 | 0 | 0.58974 | 30016 | 0.999839 |
| Active/Idle Windows | 8 | 0 | 0 | 8 | 0 | 0 | 264782 | 1.0747e+08 | 0.949113 |
| OVERALL | 76 | 7 | 30 | 39 | 0 | 0 | 98576.6 | 8.72643e+08 | 0.969185 |

Matched singleton flows: **516,254**; Java unmatched: **179,002**; Rust unmatched: **57,076**. Quarantined rows: Java **91,248**, Rust **16,923**; invalid identities: Java **0**, Rust **0**. Raw timestamp matches: **0**; timezone-normalized timestamp matches: **516,254**; inferred Java-minus-Rust offset: **+10800 s**.

#### Per-Feature Results

| Feature | Category | Flows | Missing | Non-finite mismatch | Exact flows | Exact rate | MAE | Max diff | Pearson r | Status |
|---|---|---|---|---|---|---|---|---|---|---|
| Flow Duration | Flow Duration & Counts | 516254 | 0 | 0 | 427985 | 0.82902 | 788544 | 1.0747e+08 | 0.994394 | DISCREPANCY |
| Total Fwd Packet | Flow Duration & Counts | 516254 | 0 | 0 | 427639 | 0.82835 | 0.731487 | 23 | 0.999987 | CONCORDANT |
| Total Bwd packets | Flow Duration & Counts | 516254 | 0 | 0 | 487732 | 0.944752 | 0.0567376 | 21 | 1 | CONCORDANT |
| Total Length of Fwd Packet | Total Flow Lengths | 516254 | 0 | 0 | 513917 | 0.995473 | 0.374289 | 2682 | 0.999988 | CONCORDANT |
| Total Length of Bwd Packet | Total Flow Lengths | 516254 | 0 | 0 | 511598 | 0.990981 | 12.9608 | 30660 | 1 | CONCORDANT |
| Fwd Packet Length Max | Directional Packet-Length Moments | 516254 | 0 | 0 | 516219 | 0.999932 | 0.0105103 | 1050 | 0.999993 | CONCORDANT |
| Fwd Packet Length Min | Directional Packet-Length Moments | 516254 | 0 | 0 | 516166 | 0.99983 | 0.00260918 | 641 | 0.999444 | CONCORDANT |
| Fwd Packet Length Mean | Directional Packet-Length Moments | 516254 | 0 | 0 | 429413 | 0.831786 | 1.94986 | 792.333 | 0.995748 | DISCREPANCY |
| Fwd Packet Length Std | Directional Packet-Length Moments | 516254 | 0 | 0 | 429442 | 0.831842 | 1.6909 | 1088.44 | 0.998707 | DISCREPANCY |
| Bwd Packet Length Max | Directional Packet-Length Moments | 516254 | 0 | 0 | 516182 | 0.999861 | 0.0923131 | 1292 | 0.999994 | CONCORDANT |
| Bwd Packet Length Min | Directional Packet-Length Moments | 516254 | 0 | 0 | 516248 | 0.999988 | 0.00305857 | 1342 | 0.999651 | CONCORDANT |
| Bwd Packet Length Mean | Directional Packet-Length Moments | 516254 | 0 | 0 | 488638 | 0.946507 | 18.443 | 1095 | 0.995387 | DISCREPANCY |
| Bwd Packet Length Std | Directional Packet-Length Moments | 516254 | 0 | 0 | 488643 | 0.946517 | 15.4893 | 2505.21 | 0.998578 | DISCREPANCY |
| Flow Bytes/s | Rates & Ratios | 515874 | 380 | 2 | 429674 | 0.832905 | 7797.88 | 9.58298e+07 | 0.999359 | CONCORDANT |
| Flow Packets/s | Rates & Ratios | 516254 | 0 | 382 | 426636 | 0.826407 | 264.736 | 2e+06 | 0.988726 | DISCREPANCY |
| Flow IAT Mean | Inter-Arrival Times | 516254 | 0 | 0 | 427057 | 0.827223 | 59705.5 | 1.3858e+07 | 0.997341 | DISCREPANCY |
| Flow IAT Std | Inter-Arrival Times | 516254 | 0 | 0 | 427069 | 0.827246 | 183073 | 3.4942e+07 | 0.991265 | DISCREPANCY |
| Flow IAT Max | Inter-Arrival Times | 516254 | 0 | 0 | 456307 | 0.883881 | 665760 | 1.05348e+08 | 0.97832 | DISCREPANCY |
| Flow IAT Min | Inter-Arrival Times | 516254 | 0 | 0 | 469005 | 0.908477 | 149.189 | 1.51523e+06 | 0.999963 | CONCORDANT |
| Fwd IAT Total | Inter-Arrival Times | 516254 | 0 | 0 | 427733 | 0.828532 | 1.07314e+06 | 1.19725e+08 | 0.991655 | DISCREPANCY |
| Fwd IAT Mean | Inter-Arrival Times | 516254 | 0 | 0 | 427601 | 0.828276 | 142673 | 2.39385e+07 | 0.998373 | DISCREPANCY |
| Fwd IAT Std | Inter-Arrival Times | 516254 | 0 | 0 | 428739 | 0.830481 | 319000 | 4.87163e+07 | 0.953011 | DISCREPANCY |
| Fwd IAT Max | Inter-Arrival Times | 516254 | 0 | 0 | 442793 | 0.857704 | 853507 | 1.09134e+08 | 0.969978 | DISCREPANCY |
| Fwd IAT Min | Inter-Arrival Times | 516254 | 0 | 0 | 453648 | 0.87873 | 2692.88 | 1.02792e+07 | 0.999814 | CONCORDANT |
| Bwd IAT Total | Inter-Arrival Times | 516254 | 0 | 0 | 487825 | 0.944932 | 1219.44 | 2.50411e+07 | 0.999996 | CONCORDANT |
| Bwd IAT Mean | Inter-Arrival Times | 516254 | 0 | 0 | 487769 | 0.944824 | 1751.66 | 4.93828e+07 | 0.99996 | CONCORDANT |
| Bwd IAT Std | Inter-Arrival Times | 516254 | 0 | 0 | 488207 | 0.945672 | 2002.61 | 2.42012e+07 | 0.999933 | CONCORDANT |
| Bwd IAT Max | Inter-Arrival Times | 516254 | 0 | 0 | 514570 | 0.996738 | 275.305 | 2.00359e+07 | 0.99999 | CONCORDANT |
| Bwd IAT Min | Inter-Arrival Times | 516254 | 0 | 0 | 515341 | 0.998231 | 146.631 | 5.98011e+07 | 0.999941 | CONCORDANT |
| Fwd PSH Flags | TCP Flag Counts | 516254 | 0 | 0 | 516244 | 0.999981 | 1.93703e-05 | 1 | 0.999404 | CONCORDANT |
| Bwd PSH Flags | TCP Flag Counts | 516254 | 0 | 0 | 516254 | 1 | 0 | 0 | - | EXACT |
| Fwd URG Flags | TCP Flag Counts | 516254 | 0 | 0 | 516254 | 1 | 0 | 0 | - | EXACT |
| Bwd URG Flags | TCP Flag Counts | 516254 | 0 | 0 | 516254 | 1 | 0 | 0 | - | EXACT |
| Fwd Header Length | Directional Packet-Length Moments | 516254 | 0 | 0 | 427639 | 0.82835 | 15.1061 | 744 | 0.999988 | CONCORDANT |
| Bwd Header Length | Directional Packet-Length Moments | 516254 | 0 | 0 | 487731 | 0.94475 | 1.17548 | 420 | 1 | CONCORDANT |
| Fwd Packets/s | Rates & Ratios | 516254 | 0 | 0 | 427204 | 0.827507 | 101.286 | 1.99998e+06 | 0.996076 | DISCREPANCY |
| Bwd Packets/s | Rates & Ratios | 516254 | 0 | 0 | 431742 | 0.836298 | 57.7541 | 1e+06 | 0.992457 | DISCREPANCY |
| Packet Length Min | Aggregate Packet-Length Statistics | 516254 | 0 | 0 | 516248 | 0.999988 | 0.00056755 | 62 | 0.999979 | CONCORDANT |
| Packet Length Max | Aggregate Packet-Length Statistics | 516254 | 0 | 0 | 516188 | 0.999872 | 0.0338593 | 931 | 0.999999 | CONCORDANT |
| Packet Length Mean | Aggregate Packet-Length Statistics | 516254 | 0 | 0 | 195371 | 0.37844 | 57.1055 | 1932.5 | 0.982452 | DISCREPANCY |
| Packet Length Std | Aggregate Packet-Length Statistics | 516254 | 0 | 0 | 195824 | 0.379317 | 59.6643 | 1535.21 | 0.996875 | DISCREPANCY |
| Packet Length Variance | Aggregate Packet-Length Statistics | 516254 | 0 | 0 | 195824 | 0.379317 | 316051 | 1.12762e+07 | 0.991949 | DISCREPANCY |
| FIN Flag Count | TCP Flag Counts | 516254 | 0 | 0 | 467601 | 0.905758 | 0.0989765 | 14 | 0.929021 | DISCREPANCY |
| SYN Flag Count | TCP Flag Counts | 516254 | 0 | 0 | 516254 | 1 | 0 | 0 | 1 | EXACT |
| RST Flag Count | TCP Flag Counts | 516254 | 0 | 0 | 450924 | 0.873454 | 0.126546 | 1 | 0.781429 | DISCREPANCY |
| PSH Flag Count | TCP Flag Counts | 516254 | 0 | 0 | 509366 | 0.986658 | 0.0137917 | 6 | 0.999943 | CONCORDANT |
| ACK Flag Count | TCP Flag Counts | 516254 | 0 | 0 | 427137 | 0.827378 | 0.787736 | 44 | 0.999997 | CONCORDANT |
| URG Flag Count | TCP Flag Counts | 516254 | 0 | 0 | 516254 | 1 | 0 | 0 | - | EXACT |
| CWR Flag Count | TCP Flag Counts | 516254 | 0 | 0 | 516254 | 1 | 0 | 0 | 1 | EXACT |
| ECE Flag Count | TCP Flag Counts | 516254 | 0 | 0 | 516254 | 1 | 0 | 0 | 1 | EXACT |
| Down/Up Ratio | Rates & Ratios | 516254 | 0 | 0 | 360925 | 0.699123 | 0.177448 | 5 | 0.540748 | DISCREPANCY |
| Average Packet Size | Rates & Ratios | 516254 | 0 | 0 | 231022 | 0.447497 | 79.4382 | 3865 | 0.977387 | DISCREPANCY |
| Fwd Segment Size Avg | Rates & Ratios | 516254 | 0 | 0 | 429413 | 0.831786 | 1.94986 | 792.333 | 0.995748 | DISCREPANCY |
| Bwd Segment Size Avg | Rates & Ratios | 516254 | 0 | 0 | 488638 | 0.946507 | 18.443 | 1095 | 0.995387 | DISCREPANCY |
| Fwd Bytes/Bulk Avg | Bulk Transfer Metrics | 516254 | 0 | 0 | 500107 | 0.968723 | 59.057 | 211436 | - | DISCREPANCY |
| Fwd Packet/Bulk Avg | Bulk Transfer Metrics | 516254 | 0 | 0 | 500107 | 0.968723 | 0.179753 | 360 | - | DISCREPANCY |
| Fwd Bulk Rate Avg | Bulk Transfer Metrics | 516254 | 0 | 0 | 500107 | 0.968723 | 154603 | 4.87e+08 | - | DISCREPANCY |
| Bwd Bytes/Bulk Avg | Bulk Transfer Metrics | 516254 | 0 | 0 | 311264 | 0.602928 | 3474.64 | 1.56761e+08 | 0.921805 | DISCREPANCY |
| Bwd Packet/Bulk Avg | Bulk Transfer Metrics | 516254 | 0 | 0 | 313845 | 0.607927 | 3.55447 | 58274 | 0.909731 | DISCREPANCY |
| Bwd Bulk Rate Avg | Bulk Transfer Metrics | 516254 | 0 | 0 | 311263 | 0.602926 | 796162 | 8.72643e+08 | 0.423517 | DISCREPANCY |
| Subflow Fwd Packets | Subflow Metrics | 516254 | 0 | 0 | 449818 | 0.871311 | 0.638337 | 367 | 0.999957 | CONCORDANT |
| Subflow Fwd Bytes | Subflow Metrics | 516254 | 0 | 0 | 455698 | 0.882701 | 3.19003 | 12302 | 0.99802 | DISCREPANCY |
| Subflow Bwd Packets | Subflow Metrics | 516254 | 0 | 0 | 455784 | 0.882868 | 0.513367 | 505 | 0.999977 | CONCORDANT |
| Subflow Bwd Bytes | Subflow Metrics | 516254 | 0 | 0 | 456821 | 0.884876 | 1059.86 | 931904 | 0.999988 | CONCORDANT |
| FWD Init Win Bytes | Initial TCP Windows | 516254 | 0 | 0 | 516227 | 0.999948 | 0.426666 | 16352 | 0.999988 | CONCORDANT |
| Bwd Init Win Bytes | Initial TCP Windows | 516254 | 0 | 0 | 516176 | 0.999849 | 0.752814 | 30016 | 0.99969 | CONCORDANT |
| Fwd Act Data Pkts | Rates & Ratios | 516254 | 0 | 0 | 513920 | 0.995479 | 0.00486388 | 7 | 0.999887 | CONCORDANT |
| Fwd Seg Size Min | Rates & Ratios | 516254 | 0 | 0 | 516209 | 0.999913 | 0.001046 | 12 | 0.999951 | CONCORDANT |
| Active Mean | Active/Idle Windows | 516254 | 0 | 0 | 478832 | 0.927512 | 66298.8 | 1.09211e+07 | 0.912405 | DISCREPANCY |
| Active Std | Active/Idle Windows | 516254 | 0 | 0 | 515810 | 0.99914 | 1508.97 | 1.54448e+07 | 0.970392 | DISCREPANCY |
| Active Max | Active/Idle Windows | 516254 | 0 | 0 | 479186 | 0.928198 | 65890.9 | 1.01149e+07 | 0.957491 | DISCREPANCY |
| Active Min | Active/Idle Windows | 516254 | 0 | 0 | 478925 | 0.927693 | 66710.2 | 2.18423e+07 | 0.885537 | DISCREPANCY |
| Idle Mean | Active/Idle Windows | 516254 | 0 | 0 | 478828 | 0.927505 | 634420 | 1.0747e+08 | 0.976338 | DISCREPANCY |
| Idle Std | Active/Idle Windows | 516254 | 0 | 0 | 515790 | 0.999101 | 14479.6 | 7.08352e+07 | 0.939064 | DISCREPANCY |
| Idle Max | Active/Idle Windows | 516254 | 0 | 0 | 478936 | 0.927714 | 641536 | 1.0747e+08 | 0.975701 | DISCREPANCY |
| Idle Min | Active/Idle Windows | 516254 | 0 | 0 | 479171 | 0.928169 | 627411 | 1.0747e+08 | 0.975973 | DISCREPANCY |

### Wednesday-workingHours.pcap

| Category | Features | Exact | Concordant | Discrepant | Missing | No data | Mean MAE | Max diff | Mean r |
|---|---|---|---|---|---|---|---|---|---|
| Flow Duration & Counts | 3 | 0 | 2 | 1 | 0 | 0 | 137323 | 1.19081e+08 | 0.995792 |
| Total Flow Lengths | 2 | 0 | 2 | 0 | 0 | 0 | 6.0306 | 91980 | 0.999927 |
| Directional Packet-Length Moments | 10 | 0 | 3 | 7 | 0 | 0 | 3.71672 | 11595 | 0.996192 |
| Rates & Ratios | 10 | 0 | 3 | 7 | 0 | 0 | 4448.38 | 1.72083e+08 | 0.879127 |
| Inter-Arrival Times | 14 | 0 | 3 | 11 | 0 | 0 | 166817 | 1.19951e+08 | 0.983922 |
| TCP Flag Counts | 12 | 5 | 2 | 5 | 0 | 0 | 0.0609832 | 107 | 0.963612 |
| Aggregate Packet-Length Statistics | 5 | 0 | 1 | 4 | 0 | 0 | 11901.6 | 1.48411e+07 | 0.992436 |
| Bulk Transfer Metrics | 6 | 0 | 0 | 6 | 0 | 0 | 537641 | 7.91297e+08 | 0.251168 |
| Subflow Metrics | 4 | 0 | 4 | 0 | 0 | 0 | 10.3215 | 3.00072e+06 | 0.999822 |
| Initial TCP Windows | 2 | 0 | 1 | 1 | 0 | 0 | 19.8 | 48919 | 0.998794 |
| Active/Idle Windows | 8 | 0 | 0 | 8 | 0 | 0 | 112856 | 1.19081e+08 | 0.924901 |
| OVERALL | 76 | 5 | 21 | 50 | 0 | 0 | 91845 | 7.91297e+08 | 0.932406 |

Matched singleton flows: **387,242**; Java unmatched: **389,794**; Rust unmatched: **219,063**. Quarantined rows: Java **289,652**, Rust **127,294**; invalid identities: Java **0**, Rust **0**. Raw timestamp matches: **0**; timezone-normalized timestamp matches: **387,242**; inferred Java-minus-Rust offset: **+10800 s**.

#### Per-Feature Results

| Feature | Category | Flows | Missing | Non-finite mismatch | Exact flows | Exact rate | MAE | Max diff | Pearson r | Status |
|---|---|---|---|---|---|---|---|---|---|---|
| Flow Duration | Flow Duration & Counts | 387242 | 0 | 0 | 308997 | 0.797943 | 411969 | 1.19081e+08 | 0.987378 | DISCREPANCY |
| Total Fwd Packet | Flow Duration & Counts | 387242 | 0 | 0 | 309254 | 0.798607 | 0.468991 | 66 | 0.999999 | CONCORDANT |
| Total Bwd packets | Flow Duration & Counts | 387242 | 0 | 0 | 371515 | 0.959387 | 0.0458731 | 41 | 1 | CONCORDANT |
| Total Length of Fwd Packet | Total Flow Lengths | 387242 | 0 | 0 | 381565 | 0.98534 | 2.72766 | 11595 | 0.999855 | CONCORDANT |
| Total Length of Bwd Packet | Total Flow Lengths | 387242 | 0 | 0 | 386686 | 0.998564 | 9.33354 | 91980 | 1 | CONCORDANT |
| Fwd Packet Length Max | Directional Packet-Length Moments | 387242 | 0 | 0 | 386526 | 0.998151 | 0.755259 | 11595 | 0.996609 | DISCREPANCY |
| Fwd Packet Length Min | Directional Packet-Length Moments | 387242 | 0 | 0 | 386974 | 0.999308 | 0.0116387 | 1448 | 0.996981 | DISCREPANCY |
| Fwd Packet Length Mean | Directional Packet-Length Moments | 387242 | 0 | 0 | 323125 | 0.834427 | 6.50303 | 2898.75 | 0.987514 | DISCREPANCY |
| Fwd Packet Length Std | Directional Packet-Length Moments | 387242 | 0 | 0 | 323459 | 0.835289 | 5.36535 | 5797.5 | 0.992951 | DISCREPANCY |
| Bwd Packet Length Max | Directional Packet-Length Moments | 387242 | 0 | 0 | 386886 | 0.999081 | 4.4696 | 11595 | 0.996156 | DISCREPANCY |
| Bwd Packet Length Min | Directional Packet-Length Moments | 387242 | 0 | 0 | 387239 | 0.999992 | 0.000805698 | 212 | 0.999989 | CONCORDANT |
| Bwd Packet Length Mean | Directional Packet-Length Moments | 387242 | 0 | 0 | 384160 | 0.992041 | 2.08138 | 2898.75 | 0.995517 | DISCREPANCY |
| Bwd Packet Length Std | Directional Packet-Length Moments | 387242 | 0 | 0 | 384163 | 0.992049 | 2.14783 | 5797.5 | 0.996202 | DISCREPANCY |
| Flow Bytes/s | Rates & Ratios | 387121 | 121 | 2 | 322886 | 0.83407 | 1678.01 | 1.72083e+08 | 0.999153 | CONCORDANT |
| Flow Packets/s | Rates & Ratios | 387242 | 0 | 123 | 308295 | 0.79613 | 21378.7 | 2.99992e+06 | 0.617716 | DISCREPANCY |
| Flow IAT Mean | Inter-Arrival Times | 387242 | 0 | 0 | 308416 | 0.796443 | 44959.7 | 1.6976e+07 | 0.994392 | DISCREPANCY |
| Flow IAT Std | Inter-Arrival Times | 387242 | 0 | 0 | 308429 | 0.796476 | 112466 | 3.93962e+07 | 0.982953 | DISCREPANCY |
| Flow IAT Max | Inter-Arrival Times | 387242 | 0 | 0 | 371354 | 0.958971 | 352235 | 1.18369e+08 | 0.958898 | DISCREPANCY |
| Flow IAT Min | Inter-Arrival Times | 387242 | 0 | 0 | 348773 | 0.900659 | 298.522 | 1.97321e+07 | 0.999599 | CONCORDANT |
| Fwd IAT Total | Inter-Arrival Times | 387242 | 0 | 0 | 309369 | 0.798904 | 765451 | 1.19951e+08 | 0.984252 | DISCREPANCY |
| Fwd IAT Mean | Inter-Arrival Times | 387242 | 0 | 0 | 309225 | 0.798532 | 127356 | 2.71063e+07 | 0.996088 | DISCREPANCY |
| Fwd IAT Std | Inter-Arrival Times | 387242 | 0 | 0 | 312183 | 0.80617 | 214693 | 5.31571e+07 | 0.945405 | DISCREPANCY |
| Fwd IAT Max | Inter-Arrival Times | 387242 | 0 | 0 | 349172 | 0.901689 | 476182 | 1.19057e+08 | 0.954758 | DISCREPANCY |
| Fwd IAT Min | Inter-Arrival Times | 387242 | 0 | 0 | 335797 | 0.86715 | 5323.92 | 1.97321e+07 | 0.999798 | CONCORDANT |
| Bwd IAT Total | Inter-Arrival Times | 387242 | 0 | 0 | 383025 | 0.98911 | 93197.6 | 1.1184e+08 | 0.995642 | DISCREPANCY |
| Bwd IAT Mean | Inter-Arrival Times | 387242 | 0 | 0 | 382978 | 0.988989 | 18261.6 | 2.75299e+07 | 0.998594 | DISCREPANCY |
| Bwd IAT Std | Inter-Arrival Times | 387242 | 0 | 0 | 383636 | 0.990688 | 37809.5 | 5.2223e+07 | 0.979999 | DISCREPANCY |
| Bwd IAT Max | Inter-Arrival Times | 387242 | 0 | 0 | 385767 | 0.996191 | 87112.6 | 1.06835e+08 | 0.984528 | DISCREPANCY |
| Bwd IAT Min | Inter-Arrival Times | 387242 | 0 | 0 | 385787 | 0.996243 | 86.6046 | 6.24098e+06 | 0.999999 | CONCORDANT |
| Fwd PSH Flags | TCP Flag Counts | 387242 | 0 | 0 | 387107 | 0.999651 | 0.000348619 | 1 | 0.993993 | DISCREPANCY |
| Bwd PSH Flags | TCP Flag Counts | 387242 | 0 | 0 | 387242 | 1 | 0 | 0 | - | EXACT |
| Fwd URG Flags | TCP Flag Counts | 387242 | 0 | 0 | 387242 | 1 | 0 | 0 | - | EXACT |
| Bwd URG Flags | TCP Flag Counts | 387242 | 0 | 0 | 387242 | 1 | 0 | 0 | - | EXACT |
| Fwd Header Length | Directional Packet-Length Moments | 387242 | 0 | 0 | 309253 | 0.798604 | 14.4149 | 2088 | 0.999998 | CONCORDANT |
| Bwd Header Length | Directional Packet-Length Moments | 387242 | 0 | 0 | 371515 | 0.959387 | 1.41742 | 820 | 1 | CONCORDANT |
| Fwd Packets/s | Rates & Ratios | 387242 | 0 | 0 | 308624 | 0.79698 | 21286.5 | 2.99996e+06 | 0.613953 | DISCREPANCY |
| Bwd Packets/s | Rates & Ratios | 387242 | 0 | 0 | 313747 | 0.810209 | 95.13 | 1e+06 | 0.908842 | DISCREPANCY |
| Packet Length Min | Aggregate Packet-Length Statistics | 387242 | 0 | 0 | 387239 | 0.999992 | 0.00033829 | 50 | 0.999992 | CONCORDANT |
| Packet Length Max | Aggregate Packet-Length Statistics | 387242 | 0 | 0 | 386699 | 0.998598 | 4.84922 | 11595 | 0.996025 | DISCREPANCY |
| Packet Length Mean | Aggregate Packet-Length Statistics | 387242 | 0 | 0 | 63690 | 0.164471 | 23.8458 | 1326.33 | 0.98445 | DISCREPANCY |
| Packet Length Std | Aggregate Packet-Length Statistics | 387242 | 0 | 0 | 64222 | 0.165845 | 18.1195 | 3852.41 | 0.993689 | DISCREPANCY |
| Packet Length Variance | Aggregate Packet-Length Statistics | 387242 | 0 | 0 | 64222 | 0.165845 | 59461.2 | 1.48411e+07 | 0.988024 | DISCREPANCY |
| FIN Flag Count | TCP Flag Counts | 387242 | 0 | 0 | 337570 | 0.871729 | 0.138237 | 34 | 0.89295 | DISCREPANCY |
| SYN Flag Count | TCP Flag Counts | 387242 | 0 | 0 | 386938 | 0.999215 | 0.00157008 | 2 | 0.998989 | DISCREPANCY |
| RST Flag Count | TCP Flag Counts | 387242 | 0 | 0 | 351848 | 0.9086 | 0.0914002 | 1 | 0.82475 | DISCREPANCY |
| PSH Flag Count | TCP Flag Counts | 387242 | 0 | 0 | 381421 | 0.984968 | 0.0182444 | 8 | 0.999968 | CONCORDANT |
| ACK Flag Count | TCP Flag Counts | 387242 | 0 | 0 | 308879 | 0.797638 | 0.481996 | 107 | 1 | CONCORDANT |
| URG Flag Count | TCP Flag Counts | 387242 | 0 | 0 | 387242 | 1 | 0 | 0 | - | EXACT |
| CWR Flag Count | TCP Flag Counts | 387242 | 0 | 0 | 387241 | 0.999997 | 2.58236e-06 | 1 | 0.998249 | DISCREPANCY |
| ECE Flag Count | TCP Flag Counts | 387242 | 0 | 0 | 387242 | 1 | 0 | 0 | 1 | EXACT |
| Down/Up Ratio | Rates & Ratios | 387242 | 0 | 0 | 233389 | 0.602695 | 0.214735 | 2 | 0.690528 | DISCREPANCY |
| Average Packet Size | Rates & Ratios | 387242 | 0 | 0 | 106933 | 0.27614 | 36.7366 | 1460 | 0.979495 | DISCREPANCY |
| Fwd Segment Size Avg | Rates & Ratios | 387242 | 0 | 0 | 323125 | 0.834427 | 6.50303 | 2898.75 | 0.987514 | DISCREPANCY |
| Bwd Segment Size Avg | Rates & Ratios | 387242 | 0 | 0 | 384160 | 0.992041 | 2.08138 | 2898.75 | 0.995517 | DISCREPANCY |
| Fwd Bytes/Bulk Avg | Bulk Transfer Metrics | 387242 | 0 | 0 | 366893 | 0.947451 | 133.859 | 351373 | - | DISCREPANCY |
| Fwd Packet/Bulk Avg | Bulk Transfer Metrics | 387242 | 0 | 0 | 366893 | 0.947451 | 0.293943 | 110 | - | DISCREPANCY |
| Fwd Bulk Rate Avg | Bulk Transfer Metrics | 387242 | 0 | 0 | 366893 | 0.947451 | 306413 | 7.91297e+08 | - | DISCREPANCY |
| Bwd Bytes/Bulk Avg | Bulk Transfer Metrics | 387242 | 0 | 0 | 142532 | 0.36807 | 10443 | 5.81598e+08 | 0.380859 | DISCREPANCY |
| Bwd Packet/Bulk Avg | Bulk Transfer Metrics | 387242 | 0 | 0 | 142985 | 0.369239 | 7.68904 | 268250 | 0.314024 | DISCREPANCY |
| Bwd Bulk Rate Avg | Bulk Transfer Metrics | 387242 | 0 | 0 | 142532 | 0.36807 | 2.90885e+06 | 7.35776e+08 | 0.0586193 | DISCREPANCY |
| Subflow Fwd Packets | Subflow Metrics | 387242 | 0 | 0 | 363501 | 0.938692 | 0.124207 | 2274 | 0.999967 | CONCORDANT |
| Subflow Fwd Bytes | Subflow Metrics | 387242 | 0 | 0 | 380229 | 0.98189 | 2.18755 | 9738 | 0.999342 | CONCORDANT |
| Subflow Bwd Packets | Subflow Metrics | 387242 | 0 | 0 | 383104 | 0.989314 | 0.0306165 | 1992 | 0.999984 | CONCORDANT |
| Subflow Bwd Bytes | Subflow Metrics | 387242 | 0 | 0 | 383769 | 0.991031 | 38.9435 | 3.00072e+06 | 0.999994 | CONCORDANT |
| FWD Init Win Bytes | Initial TCP Windows | 387242 | 0 | 0 | 375478 | 0.969621 | 30.8771 | 28949 | 0.998248 | DISCREPANCY |
| Bwd Init Win Bytes | Initial TCP Windows | 387242 | 0 | 0 | 374880 | 0.968077 | 8.72287 | 48919 | 0.99934 | CONCORDANT |
| Fwd Act Data Pkts | Rates & Ratios | 387242 | 0 | 0 | 381698 | 0.985683 | 0.0166924 | 8 | 0.999507 | CONCORDANT |
| Fwd Seg Size Min | Rates & Ratios | 387242 | 0 | 0 | 386697 | 0.998593 | 0.0168887 | 12 | 0.999041 | CONCORDANT |
| Active Mean | Active/Idle Windows | 387242 | 0 | 0 | 383976 | 0.991566 | 19509.9 | 1.69603e+07 | 0.943132 | DISCREPANCY |
| Active Std | Active/Idle Windows | 387242 | 0 | 0 | 384761 | 0.993593 | 10136.7 | 1.14187e+07 | 0.956554 | DISCREPANCY |
| Active Max | Active/Idle Windows | 387242 | 0 | 0 | 384710 | 0.993461 | 22972.3 | 1.69603e+07 | 0.965707 | DISCREPANCY |
| Active Min | Active/Idle Windows | 387242 | 0 | 0 | 385931 | 0.996615 | 15869.5 | 1.69603e+07 | 0.926758 | DISCREPANCY |
| Idle Mean | Active/Idle Windows | 387242 | 0 | 0 | 383934 | 0.991458 | 200410 | 1.19081e+08 | 0.984001 | DISCREPANCY |
| Idle Std | Active/Idle Windows | 387242 | 0 | 0 | 384528 | 0.992991 | 194639 | 7.55196e+07 | 0.674318 | DISCREPANCY |
| Idle Max | Active/Idle Windows | 387242 | 0 | 0 | 384101 | 0.991889 | 358205 | 1.19081e+08 | 0.95821 | DISCREPANCY |
| Idle Min | Active/Idle Windows | 387242 | 0 | 0 | 386335 | 0.997658 | 81103.8 | 1.19081e+08 | 0.990531 | DISCREPANCY |

## Root-Cause Interpretation

- The dominant mismatch is flow segmentation, not uniform feature arithmetic. Java's backward-FIN branch tests `bwdFIN + bwdFIN`, while Rust requires one FIN in each direction; Java also discards repeated same-direction FIN packets. Terminal FIN/ACK packets therefore land in different rows and propagate into duration, count, length, IAT, rate, window, and active/idle differences.
- On absolute-age timeout, Java creates the replacement flow with the previous flow's direction, while Rust re-bases direction on the timeout-triggering packet. This creates directional mismatches and additional conservative matcher exclusions.
- Java's bulk-direction test compares source byte-array references rather than values, routing effectively all payload traffic to the backward tracker. Java also double-counts the first payload in aggregate packet-length statistics and performs integer division for Down/Up Ratio.
- Parser coverage and protocol handling also differ: Java `Cmd` disables IPv6 and assigns protocol/port zero to decoded IPv4 packets that are neither TCP nor UDP; Rust accepts IPv6 and synthesizes ports for other protocols.
- Globally exact features are limited to zero-valued SYN/PSH/URG/CWR/ECE flag fields and vary by capture. The cell-level percentage is therefore not evidence of full semantic parity.

## Reproduction

```powershell
C:\Users\bloodraven\AppData\Local\Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0\python.exe "C:\Users\bloodraven\Desktop\02_Projects\00. My Projects\OpenCode\Rust-CICFlow\scripts\run_java_rust_experiments.py" --data-dir "C:\Users\bloodraven\Desktop\02_Projects\00. My Projects\OpenCode\Rust-CICFlow\datasets\CIC-IDS2017\pcap" --datasets Friday-WorkingHours.pcap,Wednesday-workingHours.pcap --output-root "C:\Users\bloodraven\Desktop\02_Projects\00. My Projects\OpenCode\Rust-CICFlow\experiments" --run-name 20260925-133053_Bloodraven_Java_Rust_W4_W5-rerun --java-home "C:/Program Files/Eclipse Adoptium/jdk-11.0.32.101-hotspot" --java-repo C:/Users/bloodraven/AppData/Local/Temp/opencode/CICFlowMeter-java --java-jar C:/Users/bloodraven/AppData/Local/Temp/opencode/CICFlowMeter-java/target/CICFlowMeterV3-0.0.4-SNAPSHOT.jar --jnetpcap-dir C:/Users/bloodraven/AppData/Local/Temp/opencode/CICFlowMeter-java/jnetpcap/win/jnetpcap-1.4.r1425 --maven-home C:/Users/bloodraven/AppData/Local/Temp/opencode/apache-maven-3.9.16 --rust-bin "C:\Users\bloodraven\Desktop\02_Projects\00. My Projects\OpenCode\Rust-CICFlow\target\release\cicflowmeter.exe" --reps 3 --timeout 7200 --flow-timeout 120000000 --activity-timeout 5000000 --min-packets 2 --label NeedManualLabel --java-xms 256m --java-xmx 4g
```

Machine-readable measurements are in `raw_results.json`; per-feature CSVs are under `datasets/`; complete process logs and Java GC logs are retained under `logs/`.

## Interpretation Limits

- These are Windows x64 local-host measurements, not the legacy dual-EPYC Linux measurements.
- The runner measures end-to-end CSV generation and does not claim packet-level intra-file parallelism.
- Java timestamp rendering uses the host timezone while Rust emits UTC. The matcher infers and removes the constant offset for flow alignment, but raw and normalized timestamp agreement are both reported.
- The globally exact `features_exact/76` metric requires every matched cell in a feature to be exact. The exact-cell percentage is a micro-average dominated by zero-valued flags/windows and is conditional on singleton rows; neither value is a whole-dataset flow match rate.
- Known Java implementation differences include first-payload double counting, integer Down/Up division, and byte-array-reference direction tests in legacy bulk tracking.
- The fresh Python memory-limit result is recorded separately; it demonstrates an induced 1.5 GiB job-commit failure and does not verify the historical natural >8 GB OOM claim.
