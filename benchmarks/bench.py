"""WP0b: throughput baseline for the WP0 implementation against hashlib.

The rig is validated before any number is quoted: if the hashlib reference does not
land in a plausible range, the machine or the harness is wrong and both numbers are
worthless. Reference for Apple Silicon with SHA extensions, hashlib usually sits at
several hundred MB/s to low GB/s; pure Python should be three orders below it.
"""

from __future__ import annotations

import hashlib
import statistics
import time

from models import sha256 as mine

SIZES = [80, 1_024, 65_536, 1_048_576]
REPEATS = 5


def timeit(fn, data: bytes, budget_s: float = 0.25) -> float:
    """Return bytes/second, min-of-REPEATS over a fixed time budget."""
    best = 0.0
    for _ in range(REPEATS):
        start = time.perf_counter()
        ops = 0
        while time.perf_counter() - start < budget_s:
            fn(data)
            ops += 1
        elapsed = time.perf_counter() - start
        if ops:
            best = max(best, ops * len(data) / elapsed)
    return best


def main() -> None:
    hashlib_rate = timeit(hashlib.sha256, b"\x00" * 65_536)
    print(f"rig self-check: hashlib sha256 = {hashlib_rate / 1e6:,.1f} MB/s")
    if hashlib_rate < 20e6:
        raise SystemExit(
            "hashlib reference implausibly slow — timing rig or machine is "
            "contended; refusing to quote any number from this run"
        )
    print("rig self-check passed\n")

    print(f"{'size':>10}  {'own MB/s':>12}  {'hashlib MB/s':>14}  {'hashlib/own':>12}")
    for size in SIZES:
        data = bytes(range(256)) * (size // 256) + bytes(size % 256)
        own = timeit(mine.sha256, data)
        ref = timeit(hashlib.sha256, data)
        print(
            f"{size:>10,}  {own / 1e6:>12,.2f}  {ref / 1e6:>14,.1f}  {ref / own:>12,.0f}x"
        )

    block_rate = timeit(lambda b: mine.compress(tuple(mine.IV), b[:64]), b"\x00" * 64)
    print(f"\nown implementation, single 64-byte compression: {block_rate / 1e6:,.2f} MB/s "
          f"= {block_rate / 64:,.0f} compressions/s")


if __name__ == "__main__":
    main()
