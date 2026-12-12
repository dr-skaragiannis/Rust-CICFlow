| finding | measured | head | patched |
|---|---|---|---|
| file_alloc_64MiB | rc=0x00000001, 1168 MiB,     failed to fill whole buffer | rc=0x00000001, 1170 MiB,     failed to fill whole buffer | rc=0x00000001, 4 MiB, Error: PCAP format error: Invalid PCAPNG block length: 1232928800 |
| file_panic_src_flow_generator_rs_135 | rc=0x00000001, 4 MiB,     failed to fill whole buffer | rc=0x00000001, 4 MiB,     failed to fill whole buffer | rc=0x00000001, 4 MiB,     failed to fill whole buffer |
| file_panic_src_flow_generator_rs_83 | rc=0x00000001, 152 MiB,     failed to fill whole buffer | rc=0x00000001, 144 MiB,     failed to fill whole buffer | rc=0x00000001, 4 MiB, Error: PCAP format error: Invalid PCAPNG block length: 167772289 |
| file_panic_src_flow_subflow_rs_43 | rc=0x00000000, 4 MiB, CICFLOW_SUMMARY packets=34 valid=34 flows=5 elapsed_ms=8 | rc=0x00000000, 4 MiB, CICFLOW_SUMMARY packets=34 valid=34 flows=5 elapsed_ms=1 | rc=0x00000000, 4 MiB, CICFLOW_SUMMARY packets=33 valid=33 flows=5 elapsed_ms=1 |
| file_panic_src_flow_subflow_rs_54 | rc=0x00000001, 5 MiB,     failed to fill whole buffer | rc=0x00000001, 5 MiB,     failed to fill whole buffer | rc=0x00000001, 4 MiB,     failed to fill whole buffer |
| file_panic_src_reader_pcap_rs_111 | rc=0xC0000409, 5 MiB, note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace | rc=0xC0000409, 5 MiB, note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace | rc=0x00000001, 4 MiB, Error: PCAP format error: Invalid PCAPNG section header block length: 0 |
