# CICFlow vs Rust-CICFlow — Experimental Comparison Report

**Platform:** `Local_Computer`  
**Date/Time:** 2026-09-24 19:50:07  
**System:** Windows 10 (AMD64) — AMD64 Family 25 Model 68 Stepping 1, AuthenticAMD  
**Python:** 3.11.9  ·  **Rust:** cargo 1.98.0 (797e8a9bc 2026-08-05)  
**CICFlow (Python) package:** 0.2.0  
**Flags:** reps=1, threads=1, flow-timeout=120000000, activity-timeout=5000000, min-packets-per-flow=2, compat=False


---

## 1. Datasets

| Dataset | Size | Packets | Rust flows | Python flows |
|---|---|---|---|---|
| defcon26_mid.pcapng | 106.3 MB | 200000 | 13047 | 12879 |
| defcon26_tail.pcapng | 50.4 MB | 200000 | 9239 | 6705 |

---

## 2. Throughput & Processing Time

| Dataset | Packets | Rust time (s) | Python time (s) | Rust (pkts/s) | Python (pkts/s) | Speedup |
|---|---|---|---|---|---|---|
| defcon26_mid.pcapng | 200000 | 1.2108 | 255.5563 | 165,181 | 783 | 211.1x |
| defcon26_tail.pcapng | 200000 | 0.8890 | 220.7134 | 224,960 | 906 | 248.3x |

### Throughput comparison

![Throughput](plots/throughput_comparison.png)

### Processing time comparison

![Processing time](plots/processing_time_comparison.png)

### Speedup

![Speedup](plots/speedup_bar.png)


---

## 3. Memory

| Dataset | Rust peak RSS (MB) | Python peak RSS (MB) | Ratio (Python/Rust) |
|---|---|---|---|
| defcon26_mid.pcapng | 32.59 | 1555.01 | 47.7x |
| defcon26_tail.pcapng | 24.42 | 1327.10 | 54.3x |

### Memory comparison

![Memory](plots/memory_comparison.png)


---

## 4. Flow Extraction

![Flow counts](plots/flow_count_comparison.png)


---

## 5. Feature Concordance (Rust vs Python)

| Dataset | Rust flows | Python flows | Matched | Features | Exact | Concordant | Discrepant | Mean r | Mean MAE |
|---|---|---|---|---|---|---|---|---|---|
| defcon26_mid.pcapng | 13047 | 12879 | 12719 | 76 | 5 | 24 | 47 | 0.8509 | 7512.4803 |
| defcon26_tail.pcapng | 9239 | 6705 | 6695 | 76 | 4 | 21 | 51 | 0.9027 | 52131.5576 |

### Pearson correlation heatmap (by feature group)

![Pearson](plots/concordance_pearson_heatmap.png)

### MAE heatmap (by feature group)

![MAE](plots/concordance_mae_heatmap.png)


---

### Feature-by-feature concordance — `defcon26_mid.pcapng`

| Feature | Group | Flows | MAE | Max diff | Pearson r | Status |
|---|---|---|---|---|---|---|
| Flow Duration | Flow Duration & Counts | n=12719 | 1.5032e+04 | 2.3130e+06 | 0.9996 | CONCORDANT |
| Total Fwd Packet | Flow Duration & Counts | n=12719 | 9.5165e-01 | 5.0000e+00 | 1.0000 | CONCORDANT |
| Total Bwd packets | Flow Duration & Counts | n=12719 | 7.1389e-02 | 5.0000e+00 | 1.0000 | CONCORDANT |
| Total Length of Fwd Packet | Payload Length Statistics | n=12719 | 5.8801e+02 | 4.8217e+05 | 0.9966 | DISCREPANCY |
| Total Length of Bwd Packet | Payload Length Statistics | n=12719 | 4.7228e+02 | 7.6120e+05 | 1.0000 | CONCORDANT |
| Fwd Packet Length Max | Payload Length Statistics | n=12719 | 6.6481e+01 | 2.2800e+02 | 1.0000 | CONCORDANT |
| Fwd Packet Length Min | Payload Length Statistics | n=12719 | 6.5928e+01 | 7.8000e+01 | 1.0000 | CONCORDANT |
| Fwd Packet Length Mean | Payload Length Statistics | n=12719 | 6.2049e+01 | 2.9452e+02 | 0.9972 | DISCREPANCY |
| Fwd Packet Length Std | Payload Length Statistics | n=12719 | 1.5274e+01 | 8.2940e+02 | 0.9982 | DISCREPANCY |
| Bwd Packet Length Max | Payload Length Statistics | n=12719 | 6.8961e+01 | 2.4010e+03 | 0.9983 | DISCREPANCY |
| Bwd Packet Length Min | Payload Length Statistics | n=12719 | 6.5399e+01 | 7.4000e+01 | 1.0000 | CONCORDANT |
| Bwd Packet Length Mean | Payload Length Statistics | n=12719 | 6.5729e+01 | 4.5650e+02 | 0.9981 | DISCREPANCY |
| Bwd Packet Length Std | Payload Length Statistics | n=12719 | 7.7110e+01 | 9.4701e+02 | 0.9963 | DISCREPANCY |
| Flow Bytes/s | Throughput & Rates | n=12719 | 1.7301e+04 | 5.0382e+05 | 0.9617 | DISCREPANCY |
| Flow Packets/s | Throughput & Rates | n=12719 | 4.7838e+01 | 1.3656e+03 | 0.9842 | DISCREPANCY |
| Flow IAT Mean | Inter-Arrival Times (IAT) | n=12719 | 8.3078e+03 | 1.6048e+07 | 0.8388 | DISCREPANCY |
| Flow IAT Std | Inter-Arrival Times (IAT) | n=12719 | 1.3728e+04 | 2.4352e+06 | 0.9976 | DISCREPANCY |
| Flow IAT Max | Inter-Arrival Times (IAT) | n=12719 | 7.3582e+03 | 1.6048e+07 | 0.9912 | DISCREPANCY |
| Flow IAT Min | Inter-Arrival Times (IAT) | n=12719 | 3.5026e+03 | 1.6048e+07 | 0.4631 | DISCREPANCY |
| Fwd IAT Total | Inter-Arrival Times (IAT) | n=12719 | 3.7937e+04 | 1.7084e+07 | 0.9811 | DISCREPANCY |
| Fwd IAT Mean | Inter-Arrival Times (IAT) | n=12719 | 2.2836e+04 | 1.7084e+07 | 0.7266 | DISCREPANCY |
| Fwd IAT Std | Inter-Arrival Times (IAT) | n=12719 | 2.6900e+04 | 5.7664e+06 | 0.9760 | DISCREPANCY |
| Fwd IAT Max | Inter-Arrival Times (IAT) | n=12719 | 2.3342e+04 | 1.7084e+07 | 0.9585 | DISCREPANCY |
| Fwd IAT Min | Inter-Arrival Times (IAT) | n=12719 | 1.2444e+04 | 1.7084e+07 | 0.2524 | DISCREPANCY |
| Bwd IAT Total | Inter-Arrival Times (IAT) | n=12719 | 3.3693e+04 | 2.4375e+07 | 0.9422 | DISCREPANCY |
| Bwd IAT Mean | Inter-Arrival Times (IAT) | n=12719 | 2.3466e+04 | 2.4375e+07 | 0.5906 | DISCREPANCY |
| Bwd IAT Std | Inter-Arrival Times (IAT) | n=12719 | 2.8184e+04 | 4.6562e+06 | 0.9878 | DISCREPANCY |
| Bwd IAT Max | Inter-Arrival Times (IAT) | n=12719 | 1.9010e+04 | 2.4375e+07 | 0.9095 | DISCREPANCY |
| Bwd IAT Min | Inter-Arrival Times (IAT) | n=12719 | 1.4397e+04 | 2.4375e+07 | 0.0366 | DISCREPANCY |
| Fwd PSH Flags | TCP Flags | n=12719 | 2.9485e+00 | 3.2860e+03 | 0.3322 | DISCREPANCY |
| Bwd PSH Flags | TCP Flags | n=12719 | 3.0688e+00 | 3.3130e+03 | 1.0000 | CONCORDANT |
| Fwd URG Flags | TCP Flags | n=12719 | 0.0000e+00 | 0.0000e+00 | 1.0000 | EXACT |
| Bwd URG Flags | TCP Flags | n=12719 | 0.0000e+00 | 0.0000e+00 | 1.0000 | EXACT |
| Fwd Header Length | Payload Length Statistics | n=12719 | 8.5958e+01 | 8.8944e+04 | 1.0000 | CONCORDANT |
| Bwd Header Length | Payload Length Statistics | n=12719 | 9.0001e+01 | 1.3842e+05 | 1.0000 | CONCORDANT |
| Fwd Packets/s | Flow Duration & Counts | n=12719 | 2.2507e+01 | 8.0957e+02 | 0.9843 | DISCREPANCY |
| Bwd Packets/s | Flow Duration & Counts | n=12719 | 3.5124e+01 | 5.9191e+02 | 0.9816 | DISCREPANCY |
| Packet Length Min | Payload Length Statistics | n=12719 | 6.5892e+01 | 7.8000e+01 | 1.0000 | CONCORDANT |
| Packet Length Max | Payload Length Statistics | n=12719 | 6.9508e+01 | 2.4010e+03 | 0.9988 | DISCREPANCY |
| Packet Length Mean | Payload Length Statistics | n=12719 | 5.3589e+01 | 2.7517e+02 | 0.9978 | DISCREPANCY |
| Packet Length Std | Payload Length Statistics | n=12719 | 3.6883e+01 | 6.4236e+02 | 0.9974 | DISCREPANCY |
| Packet Length Variance | Payload Length Statistics | n=12719 | 3.8351e+04 | 2.8927e+06 | 0.9988 | DISCREPANCY |
| FIN Flag Count | TCP Flags | n=12719 | 2.5710e-02 | 3.0000e+00 | 0.8369 | DISCREPANCY |
| SYN Flag Count | TCP Flags | n=12719 | 5.6608e-03 | 2.0000e+00 | 0.9826 | DISCREPANCY |
| RST Flag Count | TCP Flags | n=12719 | 5.6608e-03 | 2.0000e+00 | 0.7276 | DISCREPANCY |
| PSH Flag Count | TCP Flags | n=12719 | 5.7394e-03 | 2.0000e+00 | 1.0000 | CONCORDANT |
| ACK Flag Count | TCP Flags | n=12719 | 1.0146e+00 | 8.0000e+00 | 1.0000 | CONCORDANT |
| URG Flag Count | TCP Flags | n=12719 | 0.0000e+00 | 0.0000e+00 | 1.0000 | EXACT |
| CWR Flag Count | TCP Flags | n=12719 | 1.0268e-01 | 8.1000e+01 | 1.0000 | CONCORDANT |
| ECE Flag Count | TCP Flags | n=12719 | 1.5725e-04 | 1.0000e+00 | 0.9996 | CONCORDANT |
| Down/Up Ratio | TCP Flags | n=12719 | 1.2006e-01 | 7.0000e-01 | 0.8443 | DISCREPANCY |
| Average Packet Size | Payload Length Statistics | n=12719 | 5.3589e+01 | 2.7517e+02 | 0.9978 | DISCREPANCY |
| Fwd Segment Size Avg | Throughput & Rates | n=12719 | 6.2049e+01 | 2.9452e+02 | 0.9972 | DISCREPANCY |
| Bwd Segment Size Avg | Throughput & Rates | n=12719 | 6.5729e+01 | 4.5650e+02 | 0.9981 | DISCREPANCY |
| Fwd Bytes/Bulk Avg | TCP Window & Bulk | n=12719 | 0.0000e+00 | 0.0000e+00 | 1.0000 | EXACT |
| Fwd Packet/Bulk Avg | TCP Window & Bulk | n=12719 | 0.0000e+00 | 0.0000e+00 | 1.0000 | EXACT |
| Fwd Bulk Rate Avg | TCP Window & Bulk | n=12719 | 3.8706e-04 | 8.9251e-01 | 1.0000 | CONCORDANT |
| Bwd Bytes/Bulk Avg | TCP Window & Bulk | n=12719 | 2.4476e-01 | 1.5920e+03 | 1.0000 | CONCORDANT |
| Bwd Packet/Bulk Avg | TCP Window & Bulk | n=12719 | 1.6271e-03 | 6.0000e+00 | 0.9922 | DISCREPANCY |
| Bwd Bulk Rate Avg | TCP Window & Bulk | n=12719 | 6.8791e-01 | 6.1521e+03 | 1.0000 | CONCORDANT |
| Subflow Fwd Packets | Subflow Metrics | n=12719 | 7.9023e+00 | 7.2820e+03 | 0.0180 | DISCREPANCY |
| Subflow Fwd Bytes | Subflow Metrics | n=12719 | 1.5370e+03 | 3.9491e+06 | 0.0177 | DISCREPANCY |
| Subflow Bwd Packets | Subflow Metrics | n=12719 | 6.3319e+00 | 1.1533e+04 | 0.0129 | DISCREPANCY |
| Subflow Bwd Bytes | Subflow Metrics | n=12719 | 5.7834e+03 | 3.1414e+07 | 0.0077 | DISCREPANCY |
| FWD Init Win Bytes | TCP Window & Bulk | n=12719 | 1.7840e+02 | 6.5300e+04 | 0.9837 | DISCREPANCY |
| Bwd Init Win Bytes | TCP Window & Bulk | n=12719 | 1.0706e+01 | 4.0960e+03 | 0.9888 | DISCREPANCY |
| Fwd Act Data Pkts | Throughput & Rates | n=12719 | 6.1326e-03 | 3.0000e+00 | 1.0000 | CONCORDANT |
| Fwd Seg Size Min | Throughput & Rates | n=12719 | 1.1910e+01 | 2.4000e+01 | 1.0000 | CONCORDANT |
| Active Mean | Active/Idle Windows | n=12719 | 9.9435e+03 | 7.2382e+06 | 1.0000 | CONCORDANT |
| Active Std | Active/Idle Windows | n=12719 | 1.0662e+00 | 1.3561e+04 | 1.0000 | CONCORDANT |
| Active Max | Active/Idle Windows | n=12719 | 9.9443e+03 | 7.2382e+06 | 1.0000 | CONCORDANT |
| Active Min | Active/Idle Windows | n=12719 | 9.9427e+03 | 7.2382e+06 | 1.0000 | CONCORDANT |
| Idle Mean | Active/Idle Windows | n=12719 | 6.1389e+04 | 2.4355e+07 | 0.2518 | DISCREPANCY |
| Idle Std | Active/Idle Windows | n=12719 | 1.3824e+03 | 5.6714e+06 | 0.6421 | DISCREPANCY |
| Idle Max | Active/Idle Windows | n=12719 | 6.2363e+04 | 2.4355e+07 | 0.3274 | DISCREPANCY |
| Idle Min | Active/Idle Windows | n=12719 | 6.0415e+04 | 2.4355e+07 | 0.1712 | DISCREPANCY |

---

### Feature-by-feature concordance — `defcon26_tail.pcapng`

| Feature | Group | Flows | MAE | Max diff | Pearson r | Status |
|---|---|---|---|---|---|---|
| Flow Duration | Flow Duration & Counts | n=6695 | 3.6292e+04 | 6.9425e+06 | 0.9992 | CONCORDANT |
| Total Fwd Packet | Flow Duration & Counts | n=6695 | 1.1916e+00 | 1.8000e+01 | 0.9996 | CONCORDANT |
| Total Bwd packets | Flow Duration & Counts | n=6695 | 7.6117e-01 | 1.7000e+01 | 0.9998 | CONCORDANT |
| Total Length of Fwd Packet | Payload Length Statistics | n=6695 | 1.0648e+03 | 8.5644e+04 | 0.9680 | DISCREPANCY |
| Total Length of Bwd Packet | Payload Length Statistics | n=6695 | 9.8682e+02 | 8.4306e+04 | 0.9882 | DISCREPANCY |
| Fwd Packet Length Max | Payload Length Statistics | n=6695 | 8.5718e+01 | 4.1030e+03 | 0.9902 | DISCREPANCY |
| Fwd Packet Length Min | Payload Length Statistics | n=6695 | 6.2316e+01 | 1.9700e+02 | 0.5975 | DISCREPANCY |
| Fwd Packet Length Mean | Payload Length Statistics | n=6695 | 7.9389e+01 | 1.3713e+03 | 0.9523 | DISCREPANCY |
| Fwd Packet Length Std | Payload Length Statistics | n=6695 | 9.7079e+01 | 1.4915e+03 | 0.9829 | DISCREPANCY |
| Bwd Packet Length Max | Payload Length Statistics | n=6695 | 7.9679e+01 | 4.1030e+03 | 0.9649 | DISCREPANCY |
| Bwd Packet Length Min | Payload Length Statistics | n=6695 | 6.5165e+01 | 7.4000e+01 | 0.3072 | DISCREPANCY |
| Bwd Packet Length Mean | Payload Length Statistics | n=6695 | 6.0085e+01 | 1.1350e+03 | 0.9498 | DISCREPANCY |
| Bwd Packet Length Std | Payload Length Statistics | n=6695 | 2.9127e+01 | 1.7168e+03 | 0.9596 | DISCREPANCY |
| Flow Bytes/s | Throughput & Rates | n=6695 | 1.3862e+04 | 1.8194e+06 | 0.9180 | DISCREPANCY |
| Flow Packets/s | Throughput & Rates | n=6695 | 2.4885e+01 | 1.1695e+04 | 0.9378 | DISCREPANCY |
| Flow IAT Mean | Inter-Arrival Times (IAT) | n=6695 | 1.3263e+04 | 1.9772e+06 | 0.9928 | DISCREPANCY |
| Flow IAT Std | Inter-Arrival Times (IAT) | n=6695 | 3.9408e+04 | 6.4465e+06 | 0.9941 | DISCREPANCY |
| Flow IAT Max | Inter-Arrival Times (IAT) | n=6695 | 3.0578e+03 | 3.8245e+06 | 0.9997 | CONCORDANT |
| Flow IAT Min | Inter-Arrival Times (IAT) | n=6695 | 7.6687e+02 | 5.0740e+05 | 0.9572 | DISCREPANCY |
| Fwd IAT Total | Inter-Arrival Times (IAT) | n=6695 | 7.2692e+04 | 3.1132e+07 | 0.9892 | DISCREPANCY |
| Fwd IAT Mean | Inter-Arrival Times (IAT) | n=6695 | 4.4012e+04 | 3.1132e+07 | 0.7004 | DISCREPANCY |
| Fwd IAT Std | Inter-Arrival Times (IAT) | n=6695 | 5.7198e+04 | 8.6481e+06 | 0.9816 | DISCREPANCY |
| Fwd IAT Max | Inter-Arrival Times (IAT) | n=6695 | 4.0873e+04 | 3.1132e+07 | 0.9621 | DISCREPANCY |
| Fwd IAT Min | Inter-Arrival Times (IAT) | n=6695 | 3.7394e+04 | 3.1132e+07 | 0.3642 | DISCREPANCY |
| Bwd IAT Total | Inter-Arrival Times (IAT) | n=6695 | 4.0517e+05 | 3.0901e+07 | 0.9444 | DISCREPANCY |
| Bwd IAT Mean | Inter-Arrival Times (IAT) | n=6695 | 1.7488e+05 | 2.0006e+07 | 0.4597 | DISCREPANCY |
| Bwd IAT Std | Inter-Arrival Times (IAT) | n=6695 | 1.6897e+05 | 1.0001e+07 | 0.7899 | DISCREPANCY |
| Bwd IAT Max | Inter-Arrival Times (IAT) | n=6695 | 3.5815e+05 | 3.0779e+07 | 0.7925 | DISCREPANCY |
| Bwd IAT Min | Inter-Arrival Times (IAT) | n=6695 | 9.4711e+04 | 2.0006e+07 | 0.2413 | DISCREPANCY |
| Fwd PSH Flags | TCP Flags | n=6695 | 6.7329e+00 | 1.0520e+03 | 0.2146 | DISCREPANCY |
| Bwd PSH Flags | TCP Flags | n=6695 | 7.7494e+00 | 1.0640e+03 | 1.0000 | CONCORDANT |
| Fwd URG Flags | TCP Flags | n=6695 | 0.0000e+00 | 0.0000e+00 | 1.0000 | EXACT |
| Bwd URG Flags | TCP Flags | n=6695 | 0.0000e+00 | 0.0000e+00 | 1.0000 | EXACT |
| Fwd Header Length | Payload Length Statistics | n=6695 | 1.5650e+02 | 1.5660e+04 | 0.9996 | CONCORDANT |
| Bwd Header Length | Payload Length Statistics | n=6695 | 1.5816e+02 | 1.5348e+04 | 0.9998 | CONCORDANT |
| Fwd Packets/s | Flow Duration & Counts | n=6695 | 1.3840e+01 | 1.1695e+04 | 0.8849 | DISCREPANCY |
| Bwd Packets/s | Flow Duration & Counts | n=6695 | 1.9533e+01 | 1.9382e+03 | 0.9499 | DISCREPANCY |
| Packet Length Min | Payload Length Statistics | n=6695 | 6.1995e+01 | 7.4000e+01 | 1.0000 | CONCORDANT |
| Packet Length Max | Payload Length Statistics | n=6695 | 8.6122e+01 | 4.1030e+03 | 0.9896 | DISCREPANCY |
| Packet Length Mean | Payload Length Statistics | n=6695 | 4.7001e+01 | 5.4510e+02 | 0.9685 | DISCREPANCY |
| Packet Length Std | Payload Length Statistics | n=6695 | 5.0785e+01 | 1.1961e+03 | 0.9839 | DISCREPANCY |
| Packet Length Variance | Payload Length Statistics | n=6695 | 7.0377e+04 | 1.4306e+06 | 0.9887 | DISCREPANCY |
| FIN Flag Count | TCP Flags | n=6695 | 3.1695e-01 | 1.1000e+01 | 0.7090 | DISCREPANCY |
| SYN Flag Count | TCP Flags | n=6695 | 2.8529e-02 | 5.0000e+00 | 0.9302 | DISCREPANCY |
| RST Flag Count | TCP Flags | n=6695 | 4.5213e-01 | 1.0000e+01 | 0.3168 | DISCREPANCY |
| PSH Flag Count | TCP Flags | n=6695 | 7.8118e-02 | 1.0000e+01 | 1.0000 | CONCORDANT |
| ACK Flag Count | TCP Flags | n=6695 | 1.4868e+00 | 2.6000e+01 | 0.9998 | CONCORDANT |
| URG Flag Count | TCP Flags | n=6695 | 0.0000e+00 | 0.0000e+00 | 1.0000 | EXACT |
| CWR Flag Count | TCP Flags | n=6695 | 3.7341e-02 | 2.0000e+00 | 1.0000 | CONCORDANT |
| ECE Flag Count | TCP Flags | n=6695 | 0.0000e+00 | 0.0000e+00 | 1.0000 | EXACT |
| Down/Up Ratio | TCP Flags | n=6695 | 1.6906e-01 | 4.0000e+00 | 0.8387 | DISCREPANCY |
| Average Packet Size | Payload Length Statistics | n=6695 | 4.7001e+01 | 5.4510e+02 | 0.9685 | DISCREPANCY |
| Fwd Segment Size Avg | Throughput & Rates | n=6695 | 7.9389e+01 | 1.3713e+03 | 0.9523 | DISCREPANCY |
| Bwd Segment Size Avg | Throughput & Rates | n=6695 | 6.0085e+01 | 1.1350e+03 | 0.9498 | DISCREPANCY |
| Fwd Bytes/Bulk Avg | TCP Window & Bulk | n=6695 | 2.0452e+01 | 4.4020e+03 | 0.9740 | DISCREPANCY |
| Fwd Packet/Bulk Avg | TCP Window & Bulk | n=6695 | 3.0844e-02 | 8.0000e+00 | 0.9829 | DISCREPANCY |
| Fwd Bulk Rate Avg | TCP Window & Bulk | n=6695 | 5.0762e+03 | 7.0432e+06 | 0.9880 | DISCREPANCY |
| Bwd Bytes/Bulk Avg | TCP Window & Bulk | n=6695 | 6.0713e+01 | 3.0720e+03 | 0.8265 | DISCREPANCY |
| Bwd Packet/Bulk Avg | TCP Window & Bulk | n=6695 | 3.0554e-01 | 8.0000e+00 | 0.8233 | DISCREPANCY |
| Bwd Bulk Rate Avg | TCP Window & Bulk | n=6695 | 7.2778e+02 | 1.4028e+06 | 0.9482 | DISCREPANCY |
| Subflow Fwd Packets | Subflow Metrics | n=6695 | 1.1188e+01 | 9.1000e+02 | 0.9579 | DISCREPANCY |
| Subflow Fwd Bytes | Subflow Metrics | n=6695 | 3.4123e+03 | 1.8272e+05 | 0.9109 | DISCREPANCY |
| Subflow Bwd Packets | Subflow Metrics | n=6695 | 1.0192e+01 | 8.3300e+02 | 0.9636 | DISCREPANCY |
| Subflow Bwd Bytes | Subflow Metrics | n=6695 | 2.0791e+03 | 2.3346e+05 | 0.9648 | DISCREPANCY |
| FWD Init Win Bytes | TCP Window & Bulk | n=6695 | 7.0847e+02 | 6.5300e+04 | 0.9464 | DISCREPANCY |
| Bwd Init Win Bytes | TCP Window & Bulk | n=6695 | 1.2802e+01 | 4.0960e+03 | 0.9940 | DISCREPANCY |
| Fwd Act Data Pkts | Throughput & Rates | n=6695 | 1.0724e-01 | 1.0000e+01 | 0.9999 | CONCORDANT |
| Fwd Seg Size Min | Throughput & Rates | n=6695 | 1.0188e+01 | 2.4000e+01 | 1.0000 | CONCORDANT |
| Active Mean | Active/Idle Windows | n=6695 | 7.2891e+04 | 2.1033e+07 | 1.0000 | CONCORDANT |
| Active Std | Active/Idle Windows | n=6695 | 4.0136e+03 | 5.6045e+06 | 1.0000 | CONCORDANT |
| Active Max | Active/Idle Windows | n=6695 | 7.5729e+04 | 2.1033e+07 | 1.0000 | CONCORDANT |
| Active Min | Active/Idle Windows | n=6695 | 7.0053e+04 | 2.1033e+07 | 1.0000 | CONCORDANT |
| Idle Mean | Active/Idle Windows | n=6695 | 6.9589e+05 | 3.1132e+07 | 1.0000 | CONCORDANT |
| Idle Std | Active/Idle Windows | n=6695 | 4.9890e+03 | 6.7849e+06 | 1.0000 | CONCORDANT |
| Idle Max | Active/Idle Windows | n=6695 | 6.9942e+05 | 3.1132e+07 | 1.0000 | CONCORDANT |
| Idle Min | Active/Idle Windows | n=6695 | 6.9237e+05 | 3.1132e+07 | 1.0000 | CONCORDANT |