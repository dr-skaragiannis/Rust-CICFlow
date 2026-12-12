# Test and workload captures

Two small captures are stored here; every other capture is ignored (`*.pcap`) and generated or
downloaded by `evaluation/evaluate.py setup`. The Rust test suite does not need any of them.

| File | Packets | Size | SHA-256 | Origin |
|---|---:|---:|---|---|
| `benchmark_50k.pcap` | 50,000 | 15.6 MB | `8f1bc1f471f03249fd8b7b867d8f49595644b426e17a0a6812daa0c84ccec3a8` | generated: `python evaluation/evaluate.py setup --inputs` (deterministic, byte-identical) |
| `sample_traffic.pcap` | 43 | 19 KB | `5d7fdff394ca08f6a9adb3a1c91c5f0af353d6cdd960db9cd57cfb45a6b6419a` | excerpt of CIC-IDS2017 ("CIC sample" workload) |
| `real_traffic.pcap` | 402 | 0.9 MB | `ef3a1e1f339c09a74385cb3b3930075c642ca2d7a032e84413b9ee2fb3ab46df` | Wireshark sample capture, Linux cooked v2 ("Real mixed" workload) |

`sample_traffic.pcap` (an excerpt of CIC-IDS2017) and `real_traffic.pcap` (a capture from the Wireshark
SampleCaptures collection) are included, because the RQ1 small workloads and the RQ5 seed corpus depend on
them; their SHA-256 values above identify the exact files used in the paper. Check the redistribution terms
of the original sources before publishing the repository.
