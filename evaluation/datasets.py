"""Inputs of the evaluation: CIC-IDS2017 captures, prefixes, synthetic traces, the
robustness seeds and corrupted corpus, and the state-exhaustion attack captures.
All generators are deterministic (fixed seeds), so regenerated files are identical.
"""
from __future__ import annotations

import hashlib
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

try:  # only needed for downloading the CIC-IDS2017 captures
    import requests
except ImportError:  # pragma: no cover
    requests = None

from common import CIC_PCAP, DATA, JAVA_COMMIT, JAVA_DIR, REPO, TEST_DATA

try:  # scapy is only needed for the robustness seeds
    from scapy.all import (GRE, ICMP, IP, TCP, UDP, CookedLinux, Dot1AD, Dot1Q, Ether,
                           ICMPv6EchoRequest, IPv6, IPv6ExtHdrFragment, IPv6ExtHdrHopByHop,
                           IPv6ExtHdrRouting, Loopback, PcapNgWriter, PcapWriter, Raw, conf)
    conf.verb = 0
except ImportError:  # pragma: no cover
    PcapWriter = None

# --- from scripts/download_cicids2017.py ---
REVISION = "e810c1cc98270ec271a1df917b9de0786c33f343"

BASE_URL = f"https://huggingface.co/datasets/bvsam/cic-ids-2017/resolve/{REVISION}/pcap"

DATASETS = (
    {
        "name": "Friday-WorkingHours.pcap",
        "size": 8_839_309_056,
        "sha256": "beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0",
    },
    {
        "name": "Wednesday-workingHours.pcap",
        "size": 13_420_789_612,
        "sha256": "cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186",
    },
)

CHUNK_SIZE = 16 * 1024 * 1024

def current_size(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()

def verify(path: Path, expected_size: int, expected_hash: str) -> None:
    size = path.stat().st_size
    if size != expected_size:
        raise RuntimeError(f"size mismatch for {path}: {size} != {expected_size}")
    actual_hash = sha256_file(path)
    if actual_hash != expected_hash:
        raise RuntimeError(
            f"SHA-256 mismatch for {path}: {actual_hash} != {expected_hash}"
        )
    print(f"Verified {path.name}: {size} bytes, SHA-256 {actual_hash}")

def quarantine(path: Path) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target = path.with_name(f"{path.name}.invalid-{stamp}")
    path.replace(target)
    return target

def download(
    session: requests.Session,
    output_dir: Path,
    dataset: dict[str, object],
    retries: int,
) -> Path:
    name = str(dataset["name"])
    expected_size = int(dataset["size"])
    expected_hash = str(dataset["sha256"])
    final_path = output_dir / name
    part_path = output_dir / f"{name}.part"

    if final_path.exists():
        try:
            verify(final_path, expected_size, expected_hash)
            return final_path
        except RuntimeError as error:
            invalid = quarantine(final_path)
            print(f"{name}: quarantined invalid final file as {invalid}: {error}")

    if current_size(part_path) > expected_size:
        invalid = quarantine(part_path)
        print(f"{name}: quarantined oversized partial file as {invalid}")

    url = f"{BASE_URL}/{quote(name)}?download=true"
    attempt = 0
    while True:
        while current_size(part_path) < expected_size:
            attempt += 1
            if attempt > retries:
                raise RuntimeError(f"download exhausted {retries} retries: {name}")
            offset = current_size(part_path)
            headers = {"Range": f"bytes={offset}-"} if offset else {}
            try:
                with session.get(
                    url, headers=headers, stream=True, timeout=(30, 120)
                ) as response:
                    if response.status_code == 200:
                        mode = "wb"
                        offset = 0
                        remote_size = int(response.headers.get("Content-Length", "0"))
                    elif response.status_code == 206:
                        content_range = response.headers.get("Content-Range", "")
                        match = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", content_range)
                        if not match or int(match.group(1)) != offset:
                            raise RuntimeError(
                                f"invalid Content-Range for {name}: {content_range!r}"
                            )
                        mode = "ab"
                        remote_size = int(match.group(3))
                    else:
                        response.raise_for_status()
                        raise RuntimeError(
                            f"unexpected HTTP {response.status_code} for {name}"
                        )
                    if remote_size != expected_size:
                        raise RuntimeError(
                            f"remote size mismatch for {name}: {remote_size} != {expected_size}"
                        )

                    reported_at = time.monotonic()
                    reported_bytes = offset
                    with part_path.open(mode) as handle:
                        for chunk in response.iter_content(chunk_size=CHUNK_SIZE):
                            if not chunk:
                                continue
                            handle.write(chunk)
                            offset += len(chunk)
                            now = time.monotonic()
                            if now - reported_at >= 15:
                                speed = (offset - reported_bytes) / (
                                    now - reported_at
                                )
                                remaining = expected_size - offset
                                eta = (
                                    remaining / speed if speed > 0 else float("inf")
                                )
                                print(
                                    f"{name}: {offset:,}/{expected_size:,} bytes "
                                    f"({offset / expected_size:.1%}), "
                                    f"{speed / 1024 / 1024:.1f} MiB/s, "
                                    f"ETA {eta / 60:.1f} min",
                                    flush=True,
                                )
                                reported_at = now
                                reported_bytes = offset
                        handle.flush()
                        os.fsync(handle.fileno())
            except (OSError, requests.RequestException, RuntimeError) as error:
                if attempt >= retries:
                    raise
                print(
                    f"{name}: retry {attempt}/{retries} after {error}",
                    flush=True,
                )
                time.sleep(min(2 ** min(attempt, 6), 60))

        if not part_path.exists():
            raise RuntimeError(f"missing completed partial file: {part_path}")
        try:
            verify(part_path, expected_size, expected_hash)
        except RuntimeError as error:
            if attempt >= retries:
                raise
            invalid = quarantine(part_path)
            print(
                f"{name}: retry {attempt}/{retries}; quarantined checksum failure "
                f"as {invalid}: {error}",
                flush=True,
            )
            continue
        part_path.replace(final_path)
        return final_path

# --- from scripts/gen_benchmark_50k.py ---
SERVER_IP = bytes([10, 1, 0, 1])

SERVER_PORT = 80

ETHERTYPE_IPV4 = 0x0800

def checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b'\x00'
    s = 0
    for i in range(0, len(header), 2):
        s += (header[i] << 8) | header[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def frame_bytes(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, window, ts, payload, ip_id):
    eth = bytes.fromhex('aabbccddeeff00112233445566778899')[:12] + struct.pack('>H', ETHERTYPE_IPV4)
    tcp = struct.pack('>HHIIHHHH', src_port, dst_port, seq, ack, (20 // 4) << 12 | flags, window, 0, 0)
    total_len = 20 + 20 + len(payload)
    ip = struct.pack('>BBHHHBBH', 0x45, 0, total_len, ip_id & 0xFFFF, 0x4000, 64, 6, 0) + src_ip + dst_ip
    c = checksum(ip)
    ip = ip[:10] + struct.pack('>H', c) + ip[12:]
    frame = eth + ip + tcp + payload
    sec = int(ts)
    usec = int((ts - sec) * 1_000_000) % 1_000_000
    return struct.pack('<IIII', sec, usec, len(frame), len(frame)) + frame

def count_pcap(path):
    n = 0
    with open(path, 'rb') as f:
        f.read(24)
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            cap = struct.unpack('<I', h[8:12])[0]
            f.seek(cap, 1)
            n += 1
    return n

# --- from paper-20-Oct/compare/scripts/_make_prefix.py ---
EDITCAP_CANDIDATES = [
    "editcap",
    r"C:\Program Files\Wireshark\editcap.exe",
]

def find_editcap() -> str | None:
    for cand in EDITCAP_CANDIDATES:
        path = shutil.which(cand) or (cand if Path(cand).exists() else None)
        if path:
            return path
    return None

# --- from experiments/20261211_robustness/make_seeds.py ---
C, S = "192.168.1.10", "10.0.0.80"

C6, S6 = "2001:db8::10", "2001:db8::80"

def tcp_session(ip_c, ip_s, sport=40000, dport=80, l3=IP):
    seq_c, seq_s = 1000, 5000
    opts = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]
    return [
        l3(src=ip_c, dst=ip_s) / TCP(sport=sport, dport=dport, flags="S", seq=seq_c, options=opts),
        l3(src=ip_s, dst=ip_c) / TCP(sport=dport, dport=sport, flags="SA", seq=seq_s, ack=seq_c + 1,
                                     options=opts[:2]),
        l3(src=ip_c, dst=ip_s) / TCP(sport=sport, dport=dport, flags="A", seq=seq_c + 1, ack=seq_s + 1),
        l3(src=ip_c, dst=ip_s) / TCP(sport=sport, dport=dport, flags="PA", seq=seq_c + 1, ack=seq_s + 1)
        / Raw(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
        l3(src=ip_s, dst=ip_c) / TCP(sport=dport, dport=sport, flags="PAU", seq=seq_s + 1, ack=seq_c + 28,
                                     urgptr=3) / Raw(b"HTTP/1.1 200 OK\r\n\r\n" + bytes(600)),
        l3(src=ip_c, dst=ip_s) / TCP(sport=sport, dport=dport, flags="FA", seq=seq_c + 28, ack=seq_s + 620),
        l3(src=ip_s, dst=ip_c) / TCP(sport=dport, dport=sport, flags="FA", seq=seq_s + 620, ack=seq_c + 29),
        l3(src=ip_c, dst=ip_s) / TCP(sport=sport, dport=dport, flags="A", seq=seq_c + 29, ack=seq_s + 621),
        l3(src=ip_c, dst=ip_s) / TCP(sport=sport + 1, dport=dport, flags="S", seq=1),
        l3(src=ip_s, dst=ip_c) / TCP(sport=dport, dport=sport + 1, flags="RA", ack=2),
        l3(src=ip_c, dst=ip_s) / TCP(sport=sport + 2, dport=dport, flags="SEC", seq=7),
    ]

def l3_mix():
    pk = tcp_session(C, S)
    pk += [IP(src=C, dst="8.8.8.8") / UDP(sport=5353, dport=53) / Raw(bytes(40)),
           IP(src="8.8.8.8", dst=C) / UDP(sport=53, dport=5353) / Raw(bytes(120)),
           IP(src=C, dst=S) / ICMP(type=8) / Raw(bytes(56)),
           IP(src=S, dst=C) / ICMP(type=0) / Raw(bytes(56)),
           IP(src=C, dst=S, flags="MF", frag=0, id=77) / UDP(sport=1, dport=2) / Raw(bytes(64)),
           IP(src=C, dst=S, frag=9, id=77) / Raw(bytes(40)),
           IP(src=C, dst=S, ihl=8, options=b"\x01" * 12) / TCP(sport=1234, dport=443, flags="S"),
           IP(src=C, dst=S) / GRE() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP() / Raw(bytes(10))]
    pk += tcp_session(C6, S6, l3=IPv6)
    pk += [IPv6(src=C6, dst=S6) / IPv6ExtHdrHopByHop() / UDP(sport=9, dport=9) / Raw(bytes(30)),
           IPv6(src=C6, dst=S6) / IPv6ExtHdrRouting() / TCP(sport=7, dport=7, flags="S"),
           IPv6(src=C6, dst=S6) / IPv6ExtHdrFragment(m=1, id=5) / UDP() / Raw(bytes(48)),
           IPv6(src=C6, dst=S6) / ICMPv6EchoRequest() / Raw(bytes(32))]
    return pk

def stamp(pkts, t0=1_700_000_000.0, dt=0.001):
    for i, p in enumerate(pkts):
        p.time = t0 + i * dt
    return pkts

# --- from experiments/20261211_robustness/mutate_corpus.py ---
MUTATION_SEED = 20261211

def records(data: bytes):
    """(offset, incl_len) of every record of a little-endian classic PCAP."""
    out, off = [], 24
    while off + 16 <= len(data):
        incl = struct.unpack_from("<I", data, off + 8)[0]
        if off + 16 + incl > len(data):
            break
        out.append((off, incl))
        off += 16 + incl
    return out

def blocks(data: bytes):
    out, off = [], 0
    while off + 12 <= len(data):
        btype, blen = struct.unpack_from("<II", data, off)
        if blen < 12 or off + blen > len(data):
            break
        out.append((off, btype, blen))
        off += blen
    return out

def truncated_file(rng, d):
    recs = records(d)
    off, incl = rng.choice(recs)
    return d[: off + rng.randint(1, 15 + incl)]

def short_caplen(rng, d):
    d = bytearray(d)
    recs = records(bytes(d))
    # Rebuild the file with several records cut to a header-truncating length.
    victims = set(rng.sample(range(len(recs)), k=min(len(recs), rng.randint(1, 8))))
    out = bytearray(d[:24])
    for i, (off, incl) in enumerate(recs):
        hdr = bytearray(d[off:off + 16])
        frame = d[off + 16:off + 16 + incl]
        if i in victims:
            cut = rng.choice([0, 1, 6, 13, 14, 15, 18, 20, 24, 33, 34, 38, 40, 46, 53])
            frame = frame[:cut]
            struct.pack_into("<I", hdr, 8, len(frame))
        out += hdr + frame
    return bytes(out)

def caplen_lie(rng, d):
    d = bytearray(d)
    off, incl = rng.choice(records(bytes(d)))
    value = rng.choice([incl + 1, incl + 100, 65536, 262145, 1 << 20, 0x7FFFFFFF, 0xFFFFFFFF])
    struct.pack_into("<I", d, off + 8, value)
    return bytes(d)

def header_fields(rng, d):
    d = bytearray(d)
    recs = records(bytes(d))
    for _ in range(rng.randint(1, 4)):
        off, incl = rng.choice(recs)
        f = off + 16
        if incl < 54:
            continue
        kind = rng.randrange(7)
        if kind == 0:   # IPv4 IHL
            d[f + 14] = (d[f + 14] & 0xF0) | rng.choice([0, 1, 4, 5, 15])
        elif kind == 1:  # IPv4 total length
            struct.pack_into("!H", d, f + 16, rng.choice([0, 1, 19, 20, 0xFFFF]))
        elif kind == 2:  # TCP data offset
            d[f + 46] = (rng.choice([0, 1, 4, 15]) << 4) | (d[f + 46] & 0x0F)
        elif kind == 3:  # EtherType
            struct.pack_into("!H", d, f + 12, rng.choice([0x0000, 0x0806, 0x86DD, 0x8100, 0x88A8, 0xFFFF]))
        elif kind == 4:  # IP version nibble
            d[f + 14] = (rng.choice([0, 6, 15]) << 4) | (d[f + 14] & 0x0F)
        elif kind == 5:  # IPv4 protocol
            d[f + 23] = rng.choice([0, 6, 17, 41, 58, 255])
        else:            # IPv6-style payload length / next header at the IPv6 offsets
            struct.pack_into("!H", d, f + 18, rng.choice([0, 0xFFFF]))
            d[f + 20] = rng.choice([0, 43, 44, 59, 60, 255])
    if rng.random() < 0.3:
        # Replace one frame with a chain of 200 802.1Q tags.
        off, incl = rng.choice(recs)
        frame = bytes(d[off + 16:off + 16 + incl])
        chain = frame[:12] + b"\x81\x00\x00\x0a" * 200 + frame[12:]
        hdr = bytearray(d[off:off + 16])
        struct.pack_into("<II", hdr, 8, len(chain), len(chain))
        d = d[:off] + hdr + chain + d[off + 16 + incl:]
    return bytes(d)

def random_bytes(rng, d):
    d = bytearray(d)
    recs = records(bytes(d))
    for _ in range(rng.randint(1, 20)):
        off, incl = rng.choice(recs)
        if incl:
            d[off + 16 + rng.randrange(incl)] = rng.randrange(256)
    return bytes(d)

def timestamps(rng, d):
    d = bytearray(d)
    recs = records(bytes(d))
    for _ in range(rng.randint(1, 6)):
        off, _ = rng.choice(recs)
        kind = rng.randrange(4)
        if kind == 0:
            sec = struct.unpack_from("<I", d, off)[0]
            struct.pack_into("<I", d, off, max(0, sec - rng.randint(1, 100000)))
        elif kind == 1:
            struct.pack_into("<I", d, off + 4, rng.choice([1_000_000, 0xFFFFFFFF]))
        elif kind == 2:
            struct.pack_into("<II", d, off, 0, 0)
        else:
            struct.pack_into("<I", d, off, 0xFFFFFFFF)
    return bytes(d)

def file_header(rng, d):
    d = bytearray(d)
    kind = rng.randrange(4)
    if kind == 0:
        struct.pack_into("<I", d, 0, rng.choice([0, 0xDEADBEEF, 0xA1B2C3D5]))
    elif kind == 1:
        struct.pack_into("<I", d, 20, rng.choice([0, 9, 105, 147, 9999, 0xFFFFFFFF]))
    elif kind == 2:
        struct.pack_into("<I", d, 16, 0)
    else:
        struct.pack_into("<HH", d, 4, rng.choice([0, 3, 0xFFFF]), rng.choice([0, 9]))
    return bytes(d)

def pcapng_blocks(rng, d):
    d = bytearray(d)
    bl = blocks(bytes(d))
    off, btype, blen = rng.choice(bl)
    kind = rng.randrange(5)
    if kind == 0:
        struct.pack_into("<I", d, off + 4, rng.choice([0, 4, 8, 11]))
    elif kind == 1:
        struct.pack_into("<I", d, off + 4, rng.choice([1 << 24, 1 << 30, 0x7FFFFFF0, 0xFFFFFFF0]))
    elif kind == 2:
        struct.pack_into("<I", d, off + 4, blen + rng.choice([1, 2, 3]))
    elif kind == 3:
        struct.pack_into("<I", d, off + blen - 4, blen + 4)
    else:
        epbs = [b for b in bl if b[1] == 6] or bl
        off, _, blen = rng.choice(epbs)
        struct.pack_into("<I", d, off + 20, rng.choice([blen, 0xFFFF, 0xFFFFFFFF]))
    return bytes(d)

CLASSES = {
    "truncated_file": truncated_file,
    "short_caplen": short_caplen,
    "caplen_lie": caplen_lie,
    "header_fields": header_fields,
    "random_bytes": random_bytes,
    "timestamps": timestamps,
    "file_header": file_header,
    "pcapng_blocks": pcapng_blocks,
}

# --- from experiments/20261211_robustness/gen_attack_pcaps.py ---
ATTACK_SEED = 20261211

ETH_SRC = b"\x02\x00\x00\x00\x00\x01"

ETH_DST = b"\x02\x00\x00\x00\x00\x02"

SERVER = bytes([10, 0, 0, 80])

def ip_checksum(hdr: bytes) -> int:
    s = sum(struct.unpack("!10H", hdr))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF

def ipv4(src: bytes, dst: bytes, proto: int, payload_len: int, ident: int) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + payload_len, ident & 0xFFFF, 0x4000,
                      64, proto, 0, src, dst)
    return hdr[:10] + struct.pack("!H", ip_checksum(hdr)) + hdr[12:]

def tcp(sport: int, dport: int, seq: int, ack: int, flags: int, window: int = 64240) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                       5 << 4, flags, window, 0, 0)

def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload

SYN, RST, ACK, PSH, FIN = 0x02, 0x04, 0x10, 0x08, 0x01

class Writer:
    def __init__(self, path: Path):
        self.f = open(path, "wb", buffering=8 << 20)
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.count = 0
        self.ident = 0

    def write(self, ts_us: int, src: bytes, dst: bytes, proto: int, l4: bytes, payload: bytes = b""):
        self.ident += 1
        frame = ETH_DST + ETH_SRC + b"\x08\x00" + ipv4(src, dst, proto, len(l4) + len(payload),
                                                        self.ident) + l4 + payload
        self.f.write(struct.pack("<IIII", ts_us // 1_000_000, ts_us % 1_000_000, len(frame),
                                 len(frame)))
        self.f.write(frame)
        self.count += 1

    def close(self):
        self.f.close()

T0 = 1_700_000_000 * 1_000_000

def spoofed(rng: random.Random) -> bytes:
    return bytes([rng.randint(1, 223), rng.randint(0, 255), rng.randint(0, 255), rng.randint(1, 254)])

def syn_flood(path: Path, n: int, rate: int):
    rng = random.Random(ATTACK_SEED)
    w = Writer(path)
    step = 1_000_000 / rate
    for i in range(n):
        w.write(T0 + int(i * step), spoofed(rng), SERVER, 6,
                tcp(rng.randint(1024, 65535), 80, rng.getrandbits(32), 0, SYN))
    w.close()
    return w.count

def port_scan(path: Path, probes: int, rate: int):
    rng = random.Random(ATTACK_SEED)
    w = Writer(path)
    scanner = bytes([192, 0, 2, 66])
    step = 1_000_000 / rate
    for i in range(probes):
        host = bytes([10, 0, 1, 1 + (i % 16)])
        port = 1 + (i // 16) % 65535
        sport = 40000 + (i % 20000)
        ts = T0 + int(i * step)
        seq = rng.getrandbits(32)
        w.write(ts, scanner, host, 6, tcp(sport, port, seq, 0, SYN, 1024))
        w.write(ts + 150, host, scanner, 6, tcp(port, sport, 0, seq + 1, RST | ACK, 0))
    w.close()
    return w.count

def elephant_mice(path: Path, elephants: int, pkts_per_elephant: int, mice: int, duration_s: int):
    """Elephants send full-size data segments; every mouse is a 2-packet UDP exchange.

    Events are spread uniformly over `duration_s` and interleaved deterministically, so
    the elephants stay active (inside the flow timeout) for the whole capture.
    """
    rng = random.Random(ATTACK_SEED)
    w = Writer(path)
    total = elephants * pkts_per_elephant + mice
    step = duration_s * 1_000_000 / total
    seqs = [rng.getrandbits(32) for _ in range(elephants)]
    acks = [rng.getrandbits(32) for _ in range(elephants)]
    payload = bytes(1400)
    ts = T0
    # Open each elephant with a handshake.
    for e in range(elephants):
        c, s = bytes([172, 16, 0, 1 + e]), SERVER
        w.write(ts, c, s, 6, tcp(50000 + e, 443, seqs[e], 0, SYN))
        w.write(ts + 50, s, c, 6, tcp(443, 50000 + e, acks[e], seqs[e] + 1, SYN | ACK))
        w.write(ts + 100, c, s, 6, tcp(50000 + e, 443, seqs[e] + 1, acks[e] + 1, ACK))
        seqs[e] += 1
        acks[e] += 1
        ts += 200
    # Event i is a mouse when it falls on the mouse grid, otherwise the next elephant
    # data segment (round-robin over elephants).
    e_total = elephants * pkts_per_elephant
    e_sent = 0
    m_sent = 0
    for i in range(total):
        ts = T0 + 10_000 + int(i * step)
        if m_sent < mice and (i * mice) // total == m_sent:
            c = bytes([100, 64 + (m_sent >> 16) % 64, (m_sent >> 8) & 0xFF, m_sent & 0xFF])
            sport = 1024 + (m_sent * 7919) % 60000
            w.write(ts, c, bytes([10, 0, 0, 53]), 17, udp(sport, 53, bytes(32)))
            w.write(ts + 1, bytes([10, 0, 0, 53]), c, 17, udp(53, sport, bytes(96)))
            m_sent += 1
        elif e_sent < e_total:
            e = e_sent % elephants
            c = bytes([172, 16, 0, 1 + e])
            w.write(ts, c, SERVER, 6, tcp(50000 + e, 443, seqs[e], acks[e], ACK | PSH), payload)
            seqs[e] += len(payload)
            e_sent += 1
    # Close each elephant with a symmetric FIN exchange.
    ts += 1000
    for e in range(elephants):
        c = bytes([172, 16, 0, 1 + e])
        w.write(ts, c, SERVER, 6, tcp(50000 + e, 443, seqs[e], acks[e], FIN | ACK))
        w.write(ts + 50, SERVER, c, 6, tcp(443, 50000 + e, acks[e], seqs[e] + 1, FIN | ACK))
        w.write(ts + 100, c, SERVER, 6, tcp(50000 + e, 443, seqs[e] + 1, acks[e] + 1, ACK))
        ts += 200
    w.close()
    return w.count

SCENARIOS = {
    "syn_burst": lambda p: syn_flood(p, 3_000_000, 100_000),
    "syn_sustained": lambda p: syn_flood(p, 3_000_000, 5_000),
    "port_scan": lambda p: port_scan(p, 1_000_000, 20_000),
    "elephant_mice": lambda p: elephant_mice(p, 16, 250_000, 1_000_000, 100),
    "elephant": lambda p: elephant_mice(p, 1, 5_000_000, 1, 100),
}

# ---------------------------------------------------------------------------
# Entry points used by evaluate.py
# ---------------------------------------------------------------------------
PREFIX_DIR = DATA / "prefix"
SEED_DIR = DATA / "robustness" / "seeds"
CORPUS_DIR = DATA / "robustness" / "corpus"
ATTACK_DIR = DATA / "attack"


def download_cicids2017(retries: int = 20, verify_only: bool = False) -> None:
    """Revision-pinned Friday and Wednesday working-hours captures (size + SHA-256 checked)."""
    CIC_PCAP.mkdir(parents=True, exist_ok=True)
    for dataset in DATASETS:
        path = CIC_PCAP / str(dataset["name"])
        if verify_only or path.exists():
            verify(path, int(dataset["size"]), str(dataset["sha256"]))
            continue
        if requests is None:
            raise SystemExit("pip install requests")
        with requests.Session() as session:
            session.headers["User-Agent"] = "Rust-CICFlow-experiment-downloader/1.0"
            download(session, CIC_PCAP, dataset, retries)


def make_prefix(src: Path, dst: Path, n: int = 500_000) -> Path:
    """First n packets of a capture, losslessly (editcap; dpkt fallback)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    editcap = find_editcap()
    if editcap:
        subprocess.run([editcap, "-F", "pcapng", "-r", str(src), str(dst), f"1-{n}"], check=True)
    else:
        import dpkt
        with open(src, "rb") as fi:
            magic = fi.read(4)
            fi.seek(0)
            reader = dpkt.pcapng.Reader(fi) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(fi)
            with open(dst, "wb") as fo:
                writer = dpkt.pcapng.Writer(fo, snaplen=262144, linktype=reader.datalink())
                for i, (ts, buf) in enumerate(reader):
                    writer.writepkt(buf, ts=ts)
                    if i + 1 >= n:
                        break
        print("WARNING: editcap not found; used the dpkt fallback", file=sys.stderr)
    print(f"{dst}: {dst.stat().st_size / 1e6:.1f} MB")
    return dst


def make_prefixes() -> None:
    for name in ("Friday-WorkingHours", "Wednesday-workingHours"):
        dst = PREFIX_DIR / f"{name}_prefix500k.pcap"
        if not dst.exists():
            make_prefix(CIC_PCAP / f"{name}.pcap", dst)


def gen_benchmark_50k(output: Path = TEST_DATA / "benchmark_50k.pcap", flows: int = 500,
                      per_flow: int = 100) -> Path:
    """50,000 interleaved bidirectional TCP packets across 500 flows (seed 42)."""
    random.seed(42)
    base_ts = 1609459200.0
    clients = [(bytes([10, 0, 101 + fi // 250, 1 + fi % 250]), 40000 + fi) for fi in range(flows)]
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
        ts = base_ts
        for pkt_i in range(per_flow):
            for fi in range(flows):
                cip, cport = clients[fi]
                payload_len = random.choice([0, 0, 64, 128, 256, 384, 512, 576])
                to_forward = random.random() > 0.5
                ts += 0.00005 * (1 + (fi % 11))
                payload = b'x' * payload_len
                ip_id = fi * 1000 + pkt_i
                if pkt_i == 0:
                    flags_fwd, flags_bwd = 0x02, 0x02 | 0x08
                else:
                    base = 0x08 if payload_len else 0x00
                    flags_fwd = flags_bwd = base | 0x10
                seq_f = 1000 + pkt_i * payload_len
                ack_f = 2000 + pkt_i  # noqa: F841  (kept from the original generator)
                seq_b = 1000 + pkt_i * payload_len
                ack_b = seq_f + payload_len + (1 if flags_fwd - (flags_fwd & ~0x02) else 0)
                if to_forward:
                    pkt = frame_bytes(cip, SERVER_IP, cport, SERVER_PORT, seq_f, ack_b,
                                      flags_fwd, 65535, ts, payload, ip_id)
                else:
                    pkt = frame_bytes(SERVER_IP, cip, SERVER_PORT, cport, seq_b, seq_f,
                                      flags_bwd, 64240 if pkt_i == 1 else 65535, ts, payload, ip_id)
                f.write(pkt)
    print(f"wrote {output}: {count_pcap(output)} packets, {os.path.getsize(output) / 1e6:.1f} MB")
    return output


def make_seeds(out: Path = SEED_DIR) -> Path:
    """Robustness seed corpus: varied encapsulations as PCAP (us/ns) and PCAPNG, plus the
    two small test captures."""
    if PcapWriter is None:
        raise SystemExit("scapy is required: pip install -r evaluation/requirements.txt")
    out.mkdir(parents=True, exist_ok=True)
    mix = l3_mix()
    variants = {
        "eth": [Ether() / p for p in mix],
        "vlan": [Ether() / Dot1Q(vlan=10) / p for p in mix],
        "qinq": [Ether() / Dot1AD(vlan=100) / Dot1Q(vlan=10) / p for p in mix],
        "sll": [CookedLinux() / p for p in mix],
        "loop": [Loopback(type=2 if p.version == 4 else 24) / p for p in mix],
    }
    for name, pkts in variants.items():
        stamp(pkts)
        with PcapWriter(str(out / f"seed_{name}.pcap"), sync=True) as w:
            w.write(pkts)
    raw = stamp([p.copy() for p in mix])
    with PcapWriter(str(out / "seed_raw.pcap"), linktype=101, sync=True) as w:
        for p in raw:
            w.write(p)
    stamp(variants["eth"])
    with PcapWriter(str(out / "seed_eth_ns.pcap"), nano=True, sync=True) as w:
        w.write(variants["eth"])
    with PcapNgWriter(str(out / "seed_eth.pcapng")) as w:
        for p in variants["eth"]:
            w.write(p)
    with PcapNgWriter(str(out / "seed_vlan.pcapng")) as w:
        for p in variants["vlan"]:
            w.write(p)
    for f in ("real_traffic.pcap", "sample_traffic.pcap"):
        if (TEST_DATA / f).exists():
            shutil.copy(TEST_DATA / f, out / f"seed_{f}")
        else:
            print(f"note: {TEST_DATA / f} missing; seed skipped (see tests/data/README.md)")
    for p in sorted(out.iterdir()):
        print(f"{p.name}: {p.stat().st_size} bytes")
    return out


def mutate_corpus(seeds: Path = SEED_DIR, out: Path = CORPUS_DIR, per_class: int = 60) -> Path:
    """480 corrupted captures: 60 per defect class, derived from the Ethernet seeds."""
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(MUTATION_SEED)
    # Ethernet seeds only, so every extractor decodes the unmutated seed (the control).
    classic = [p.read_bytes() for p in sorted(seeds.glob("*.pcap"))
               if p.read_bytes()[:4] == b"\xd4\xc3\xb2\xa1" and p.stat().st_size < 100_000
               and struct.unpack_from("<I", p.read_bytes(), 20)[0] == 1]
    pcapng = [p.read_bytes() for p in sorted(seeds.glob("*.pcapng"))]
    n = 0
    for name, fn in CLASSES.items():
        pool = pcapng if name == "pcapng_blocks" else classic
        for i in range(per_class):
            data = fn(rng, rng.choice(pool))
            ext = "pcapng" if name == "pcapng_blocks" else "pcap"
            (out / f"{name}_{i:03d}.{ext}").write_bytes(data)
            n += 1
    print(f"{n} files in {out} ({per_class} per class, {len(classic)} classic + {len(pcapng)} pcapng seeds)")
    return out


def gen_attacks(out: Path = ATTACK_DIR, names=None) -> Path:
    """The five state-exhaustion workloads (about 13 GB in total)."""
    out.mkdir(parents=True, exist_ok=True)
    for name in names or list(SCENARIOS):
        path = out / f"{name}.pcap"
        if path.exists():
            print(f"{name}: exists, kept")
            continue
        n = SCENARIOS[name](path)
        print(f"{name}: {n:,} packets, {path.stat().st_size / 2**20:.1f} MiB", flush=True)
    return out


# ---------------------------------------------------------------------------
# Toolchain setup
# ---------------------------------------------------------------------------
def build_rust(live_capture: bool = False) -> None:
    """Release binary and sharded benchmark. Offline-only unless live capture is requested
    (the live-capture feature links libpcap/Npcap's wpcap)."""
    cmd = ["cargo", "build", "--release", "--bins"]
    if not live_capture:
        cmd.append("--no-default-features")
    subprocess.run(cmd, cwd=REPO, check=True)


def build_java(maven: str = "mvn") -> None:
    """Java CICFlowMeter at the reference commit, with its bundled jNetPcap."""
    if not (JAVA_DIR / ".git").exists():
        JAVA_DIR.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "https://github.com/ahlashkari/CICFlowMeter.git", str(JAVA_DIR)],
                       check=True)
    subprocess.run(["git", "checkout", "-q", JAVA_COMMIT], cwd=JAVA_DIR, check=True)
    mvn = shutil.which(maven) or shutil.which(maven + ".cmd") or maven
    jar = JAVA_DIR / "jnetpcap" / ("win" if os.name == "nt" else "linux") / "jnetpcap-1.4.r1425" / "jnetpcap.jar"
    subprocess.run([mvn, "-q", "install:install-file", f"-Dfile={jar}", "-DgroupId=org.jnetpcap",
                    "-DartifactId=jnetpcap", "-Dversion=1.4.1", "-Dpackaging=jar"], cwd=JAVA_DIR, check=True)
    subprocess.run([mvn, "-q", "-DskipTests", "package"], cwd=JAVA_DIR, check=True)
    print("built", JAVA_DIR / "target" / "CICFlowMeterV3-0.0.4-SNAPSHOT.jar")
