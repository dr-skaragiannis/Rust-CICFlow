| Class | java | python | nfstream | rust | rust_patched |
|---|---|---|---|---|---|
| truncated_file | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 |
| short_caplen | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 |
| caplen_lie | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 | 7/53/0/0/0 | 60/0/0/0/0 |
| header_fields | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 |
| random_bytes | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 |
| timestamps | 60/0/0/0/0 | 46/0/0/14/0 | 60/0/0/0/0 | 60/0/0/0/0 | 60/0/0/0/0 |
| file_header | 25/35/0/0/0 | 42/18/0/0/0 | 25/35/0/0/0 | 42/18/0/0/0 | 42/18/0/0/0 |
| pcapng_blocks | 0/0/60/0/0 | 50/10/0/0/0 | 57/3/0/0/0 | 25/35/0/0/0 | 60/0/0/0/0 |
| ALL | 385/35/60/0/0 | 438/28/0/14/0 | 442/38/0/0/0 | 374/106/0/0/0 | 462/18/0/0/0 |

cells: completed/rejected/unsupported/crash/hang

java: inputs with peak RSS > 1 GiB: 0 (max 0 MiB); files with invalid output rows: 53
python: inputs with peak RSS > 1 GiB: 43 (max 2215 MiB); files with invalid output rows: 23
    crash x14: ValueError
nfstream: inputs with peak RSS > 1 GiB: 0 (max 0 MiB); files with invalid output rows: 0
rust: inputs with peak RSS > 1 GiB: 9 (max 4094 MiB); files with invalid output rows: 48
rust_patched: inputs with peak RSS > 1 GiB: 0 (max 0 MiB); files with invalid output rows: 0
