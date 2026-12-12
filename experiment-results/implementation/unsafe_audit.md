# Unsafe-code audit (11 Dec 2026)

Crate: 3860 non-blank, non-comment lines in src/; 0 occurrences of `unsafe`;
`#![forbid(unsafe_code)]` in src/lib.rs and src/bin/main.rs (a compile error, not a lint).

Dependencies of the offline build (`cargo tree --no-default-features -e normal`), lines containing the
keyword `unsafe` in each crate's src/ (comment lines excluded; all target platforms counted):

- total: 20354 lines in 72 crates; 22 crates have none
- live-capture feature adds pcap 2.5.0 (libpcap/Npcap FFI): 112 lines

```
12530 windows-sys v0.61.2
3603 windows-sys v0.59.0
685 portable-atomic v1.15.0
668 libc v0.2.189
482 zerocopy v0.8.57
333 memchr v2.8.3
301 hashbrown v0.14.5
227 aho-corasick v1.1.5
214 allocator-api2 v0.2.21
128 crossbeam-epoch v0.9.21
104 anyhow v1.0.104
92 getrandom v0.3.4
86 rayon-core v1.13.0
81 syn v3.0.5
79 jiff v0.2.35
76 crossbeam-utils v0.8.23
71 syn v2.0.119
69 zmij v1.0.23
67 rayon v1.12.0
65 crossbeam-channel v0.5.17
55 regex-automata v0.4.18
49 console v0.15.11
47 once_cell v1.21.4
41 crossbeam-deque v0.8.8
40 byteorder v1.5.0
29 encode_unicode v1.0.0
27 ryu v1.0.23
15 ctrlc v3.5.2
13 serde_json v1.0.151
13 itoa v1.0.18
11 chrono v0.4.45
7 ahash v0.8.12
6 proc-macro2 v1.0.107
6 log v0.4.34
6 clap_lex v1.1.0
4 csv v1.4.0
3 anstyle-parse v1.0.0
3 anstream v1.0.0
2 unicode-ident v1.0.24
2 serde_core v1.0.229
2 serde v1.0.229
2 jiff-core v0.1.0
2 either v1.18.0
2 anstyle-wincon v3.0.11
1 utf8parse v0.2.2
1 thiserror-impl v1.0.69
1 regex v1.13.1
1 num-traits v0.2.19
1 anstyle-query v1.1.5
1 anstyle v1.0.14
0 windows_x86_64_gnu v0.52.6
0 windows-targets v0.52.6
0 windows-link v0.2.1
0 unicode-width v0.2.2
0 thiserror v1.0.69
0 strsim v0.11.1
0 serde_derive v1.0.229
0 regex-syntax v0.8.11
0 quote v1.0.47
0 once_cell_polyfill v1.70.2
0 number_prefix v0.4.0
0 is_terminal_polyfill v1.70.2
0 indicatif v0.17.11
0 heck v0.5.0
0 env_logger v0.11.11
0 env_filter v2.0.0
0 csv-core v0.1.13
0 colorchoice v1.0.5
0 clap_derive v4.6.4
0 clap_builder v4.6.6
0 clap v4.6.6
0 cfg-if v1.0.4
```
