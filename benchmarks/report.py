"""WP0b/WP2 report: what a laptop actually is against live Bitcoin difficulty.

    python3 report.py              # fetches live difficulty and hashrate
    python3 report.py --offline    # uses the newest fixture, no network

Every number printed here is measured or fetched at runtime. Nothing is typed in.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import struct
import sys
import time
import urllib.request

from models import pow_harness as pow_h

BASE = "https://mempool.space/api"
SECONDS_PER_YEAR = 365.2425 * 86400


def fetch_live() -> tuple[float, float]:
    with urllib.request.urlopen(f"{BASE}/v1/mining/hashrate/1m", timeout=30) as resp:
        stats = json.loads(resp.read())
    return float(stats["currentDifficulty"]), float(stats["currentHashrate"])


def newest_fixture() -> pow_h.BlockHeader:
    fixture = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "tests", "fixtures", "blocks.jsonl")
    with open(fixture, encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh if line.strip()]
    newest = max(rows, key=lambda r: r["height"])
    print(f"(offline: using fixture block {newest['height']})")
    return pow_h.parse_header(bytes.fromhex(newest["header"]))


def bits(x: float) -> float:
    return math.log2(x)


def hashlib_rate_mbps(n_bytes: int = 65536, reps: int = 2000) -> float:
    return n_bytes * reps / _timed(reps, hashlib.sha256, b"\x00" * n_bytes) / 1e6


def hashlib_blocks_per_s(n_bytes: int = 65536, reps: int = 2000) -> float:
    return n_bytes * reps / _timed(reps, hashlib.sha256, b"\x00" * n_bytes) / 64


def _timed(reps: int, fn, arg: bytes) -> float:
    start = time.perf_counter()
    for _ in range(reps):
        fn(arg)
    return time.perf_counter() - start


def hashlib_pow_rate_hps(budget_s: float = 1.0) -> float:
    """Best rate this laptop manages on honest single-thread PoW.

    Uses hashlib (SHA-NI), which is orders faster than the teaching
    implementation. The claim has to be checked against the best software
    available, not against the slowest correct code. No midstate path is
    possible through hashlib's API, so this understates by ~1.5x.
    """
    wire = bytearray(
        pow_h.BlockHeader(
            1, "00" * 32, "11" * 32, 0, pow_h.GENESIS_BITS, 0
        ).serialize()
    )
    digest = hashlib.sha256
    start, n = time.perf_counter(), 0
    while time.perf_counter() - start < budget_s:
        for _ in range(20_000):
            struct.pack_into("<I", wire, pow_h.NONCE_OFFSET, n)
            digest(digest(bytes(wire)).digest())
            n += 1
    return n / (time.perf_counter() - start)


def main() -> None:
    offline = "--offline" in sys.argv

    if offline:
        header = newest_fixture()
        difficulty = pow_h.difficulty(header.target())
        hashrate = None
    else:
        difficulty, hashrate = fetch_live()

    print("\n=== LIVE NETWORK ===")
    print(f"difficulty            {difficulty:,.4g}  ({bits(difficulty):.1f} bits)")
    trials = pow_h.hashes_from_difficulty(difficulty)
    print(f"expected trials/block {trials:,.4g}  ({bits(trials):.1f} bits)")
    if hashrate:
        print(f"network hashrate        {hashrate:,.4g} H/s  ({bits(hashrate):.1f} bits)")
        block_s = pow_h.seconds_to_block(difficulty, hashrate)
        print(f"implied block time      {block_s:,.0f} s  (target 600 s -> "
              f"{'consistent' if abs(block_s / 600 - 1) < 0.25 else 'INCONSISTENT'})")

    if hashlib_rate_mbps() < 20.0:
        raise SystemExit("hashlib implausibly slow — timing rig or machine is "
                         "contended; refusing to quote any number from this run")

    print("\n=== THIS MACHINE, MEASURED ===")
    rig = pow_h.measure_pow_rate(budget_s=1.0)
    print(f"own impl, naive       {rig['naive_hps']:,.0f} SHA-256d/s")
    print(f"own impl, midstate    {rig['midstate_hps']:,.0f} SHA-256d/s "
          f"({rig['midstate_speedup']:.2f}x)")
    print(f"hashlib compressions  {hashlib_blocks_per_s():,.0f} blocks/s (SHA-NI, for scale)")
    laptop = hashlib_pow_rate_hps()
    print(f"hashlib PoW attempts  {laptop:,.0f}/s  <- best honest laptop rate")

    print("\n=== THE CLAIM, CHECKED ===")
    print(f"laptop hashrate         {laptop:,.0f} H/s")
    if hashrate:
        print(f"network / laptop        {hashrate / laptop:,.3g}x  ({bits(hashrate / laptop):.1f} bits)")
    print(f"solo time to a block    {trials / laptop / SECONDS_PER_YEAR:,.3g} years")
    ms_work = laptop * 0.001
    print(f"work in 1 ms            {ms_work:,.3g} hashes  ({bits(ms_work):.1f} bits)")
    print(f"required speedup        {trials / ms_work:,.3g}x  "
          f"({bits(trials / ms_work):.1f} bits shaved off double SHA-256)")
    print(f"full brute force at 2^256 would need {256 - bits(ms_work):.0f} bits shaved")


if __name__ == "__main__":
    main()
