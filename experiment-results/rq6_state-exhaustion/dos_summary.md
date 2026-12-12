| scenario | engine | n | peak RSS MiB (median) | time s (median) | rows | notes |
|---|---|---|---|---|---|---|
| syn_burst | java | 3 | 4,354 | 32.3 | [None] | OutOfMemoryError; rc=1,1,1 |
| syn_burst | python | 1 | 5,292 | 900.4 | [0] | stopped at budget |
| syn_burst | nfstream | 3 | 14,066 | 257.2 | [3000000] |  |
| syn_burst | rust_head | 3 | 7,782 | 19.5 | [0] |  |
| syn_burst | rust | 3 | 7,782 | 26.4 | [0] |  |
| syn_burst | rust_cap | 3 | 1,661 | 14.1 | [0] |  |
| syn_sustained | java | 3 | 4,379 | 34.8 | [None] | OutOfMemoryError; rc=1,1,1 |
| syn_sustained | python | 1 | 5,324 | 900.5 | [0] | stopped at budget |
| syn_sustained | nfstream | 3 | 3,050 | 247.4 | [3000000] |  |
| syn_sustained | rust_head | 3 | 2,699 | 12.8 | [0] |  |
| syn_sustained | rust | 3 | 2,758 | 13.2 | [0] |  |
| syn_sustained | rust_cap | 3 | 1,661 | 12.5 | [0] |  |
| port_scan | java | 3 | 244 | 269.6 | [1000000] |  |
| port_scan | python | 1 | 4,247 | 900.7 | [0] | stopped at budget |
| port_scan | nfstream | 3 | 4,866 | 100.8 | [1000000] |  |
| port_scan | rust_head | 3 | 92 | 15.2 | [1000000] |  |
| port_scan | rust | 3 | 16 | 16.2 | [1000000] |  |
| port_scan | rust_cap | 3 | 16 | 15.8 | [1000000] |  |
| elephant_mice | java | 3 | 4,421 | 76.5 | [None] | OutOfMemoryError; rc=1,1,1 |
| elephant_mice | python | 1 | 13,589 | 901.0 | [0] | stopped at budget |
| elephant_mice | nfstream | 3 | 4,729 | 190.0 | [1000016] |  |
| elephant_mice | rust_head | 3 | 4,073 | 55.8 | [1000016] |  |
| elephant_mice | rust | 3 | 4,049 | 60.6 | [1000016] |  |
| elephant_mice | rust_cap | 3 | 2,085 | 57.8 | [1000048] |  |
| elephant | java | 3 | 1,905 | 41.1 | [2] |  |
| elephant | python | 1 | 23,734 | 746.5 | [0] | rc=4294967295 |
| elephant | nfstream | 3 | 178 | 20.1 | [2] |  |
| elephant | rust_head | 3 | 16 | 8.9 | [2] |  |
| elephant | rust | 3 | 16 | 9.6 | [2] |  |
| elephant | rust_cap | 3 | 16 | 8.9 | [2] |  |
