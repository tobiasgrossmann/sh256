"""WP10 — the bits a miner controls, and what they are worth.

The brief asks for a way to *calculate* the nonce. That presumes the scarce resource is
the header's search space. This instrument counts that space on real block fixtures and
measures whether any of it carries structure a search could exploit, so the arithmetic can
stop confusing tries with speed.

Two numbers are kept apart deliberately:

  work_bits     log2 of the trials the target demands. Hashes per second times seconds.
                This is the wall: measured at about 2^79 for the live fixtures.
  freedom_bits  log2 of the distinct headers a miner may legally present. These are
                tries. Measured at about 2^108, i.e. plentiful.

Extra freedom multiplies tries; it does not divide them. The only way a free field could
buy speed is by carrying structure — some members of the family being luckier than others.
`best_of_batch_z` measures that, and its planted levers live in
tests/test_wp10_freebits.py, because a negative is only worth the instrument's resolution.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, replace
from typing import Callable

from models import pow_harness as pow_h
from models.pow_harness import BlockHeader, parse_header
from models.sha256 import sha256

LN2 = math.log(2.0)
HASH_WIDTH = 256

# --- consensus parameters, stated rather than measured ---------------------------------
# These set the *width* of two free fields. Nothing here derives them from the BIPs, so
# the conclusions are written not to depend on them: the sensitivity is printed by main().
TWO_HOURS_S = 2 * 3600  # how far a timestamp may lead the network clock
MTP_LAG_S = 600.0  # the median-of-the-previous-eleven rule costs about one block
# Block size limits. Stated, then checked against 15 live blocks by TestLiveFreebits.
# A serialized block is NOT capped at 1,000,000 bytes: every one of the 15 blocks sampled on
# 2026-12-04 serialized to more than 1.5 million of them. Weight is what binds, and the byte
# figure below is the *base* (witness-stripped) size, which is a different quantity.
MAX_BLOCK_WEIGHT_WU = 4_000_000
MAX_BLOCK_BASE_BYTES = 1_000_000
# A byte added to the coinbase is non-witness data: it counts once in the serialized size and
# three more times as base size, so 4 weight units. Live blocks satisfy (weight - size) % 3 == 0,
# which is the same statement read the other way, and the live test asserts it.
WU_PER_BASE_BYTE = 4
EXTRANONCE_CONVENTION_BYTES = 8  # typical getblocktemplate extranonce0 + extranonce1


# --- the statistic ---------------------------------------------------------------------
def depth_bits(hash_int: int, *, width: int = HASH_WIDTH) -> float:
    """-log2(h / 2^width): how far below the maximum a PoW value sits.

    For a uniform hash this is exactly exponential with rate ln2, which pins the null
    distribution of the statistic in closed form instead of by simulation. A value of 0 is
    read as depth = width; at 2^-256 that case would itself be the headline, not a nuisance.
    """
    if hash_int <= 0:
        return float(width)
    return width - math.log2(hash_int)


def harmonic(n: int) -> float:
    return math.fsum(1.0 / i for i in range(1, n + 1))


def expected_best_depth_bits(k: int) -> float:
    """E[best of k draws] = H_k / ln2, the order statistic of an Exp(ln2) sample."""
    return harmonic(k) / LN2


def best_depth_sigma_bits(k: int) -> float:
    """sd of the best of k draws, from the same identity."""
    return math.sqrt(math.fsum(1.0 / (i * i) for i in range(1, k + 1))) / LN2


def mean_depth_z(sample_mean: float, n: int) -> float:
    """z of the sample mean against Exp(ln2), whose mean and sd are both 1/ln2."""
    if n < 2:
        return 0.0
    return (sample_mean - 1.0 / LN2) / ((1.0 / LN2) / math.sqrt(n))


def best_of_batch_z(batch_best: list[float], *, batch_size: int) -> float:
    """z of per-batch bests against the exact best-of-`batch_size` null.

    `batch_size` is the number of samples that produced each entry of `batch_best`, and it
    is not the length of that list. Conflating them was a live bug in this file: a scan of
    32 batches of 128 read as 32-of-32 and fired on blank data 60 times in 100.

    Positive z means some member of the family is deeper than chance allows, which is the
    only shape a header-side shortcut has: pick the lucky family member, mine it, win
    sooner. Zero means the family is as flat as the field model. A large negative z is the
    mirror image — no member lucky at all, which is what a barely-mixed header looks like —
    and `verdict()` fires on either sign, because a scan that only looks up is just as deaf
    as one that looks both ways and finds nothing. This is the one statistic in the repo
    claimed able to detect a shortcut, so it is planted before it is trusted.
    """
    n = len(batch_best)
    if n < 2 or batch_size < 2:
        return 0.0
    sigma = best_depth_sigma_bits(batch_size) / math.sqrt(n)
    return (sum(batch_best) / n - expected_best_depth_bits(batch_size)) / sigma


def resolution_bits(*, batches: int, batch_size: int, z: float = 3.0) -> float:
    """Smallest depth shift this design can see at `z` sigma.

    Anything smaller is not ruled out. Saying which is the difference between a measurement
    and a shrug.
    """
    return z * best_depth_sigma_bits(batch_size) / math.sqrt(batches)


# --- free-field families ----------------------------------------------------------------
def stand_in_merkle_root(index: int) -> str:
    """A fresh 32-byte root per index: the coinbase/extraNonce degree of freedom.

    Each fixture carries one real root. A pool changes it by rewriting the coinbase, and
    every value is equally reachable, so hashing a counter is the cheapest faithful
    stand-in. It is not claimed to be a real coinbase.
    """
    return sha256(b"wp10 extranonce " + index.to_bytes(8, "little")).hex()


def nonce_family(base: BlockHeader, index: int) -> BlockHeader:
    return replace(base, nonce=index & 0xFFFFFFFF)


def merkle_family(base: BlockHeader, index: int) -> BlockHeader:
    return replace(base, merkle_root=stand_in_merkle_root(index), nonce=0)


def timestamp_family(base: BlockHeader, index: int) -> BlockHeader:
    """Strictly above the previous median, within the two-hour lead: the fixture's own
    timestamp is both, so +1+i on i < TWO_HOURS_S + MTP_LAG_S stays inside the rule."""
    window = int(TWO_HOURS_S + MTP_LAG_S)
    return replace(base, timestamp=base.timestamp + 1 + (index % window), nonce=0)


TIMESTAMP_WINDOW_S = int(TWO_HOURS_S + MTP_LAG_S)


@dataclass(frozen=True)
class Family:
    """One free field: how to build its members, and how many members it really has.

    The width belongs with the family because the null depends on it. A field with 2^12.9
    distinct members scanned 65,536 times has been sampled 65,536 times *with replacement*,
    and calling that 65,536 independent observations tightens the standard error by three
    out of thin air.
    """

    build: Callable[[BlockHeader, int], BlockHeader]
    members: int  # distinct headers the field can present under the stated rules


FAMILIES: dict[str, Family] = {
    "nonce": Family(nonce_family, 2**32),
    "merkle_root": Family(merkle_family, 2**HASH_WIDTH),
    "timestamp": Family(timestamp_family, TIMESTAMP_WINDOW_S),
}

HashFn = Callable[[BlockHeader], int]


def real_hash(header: BlockHeader) -> int:
    return header.hash_int()


def reduced_round_hash(rounds: int) -> HashFn:
    """Midstate of the header's first 64 bytes at full depth, then `rounds` on the tail.

    The shape WP3 already uses for shallow-round behaviour: the template fixes the first
    block, the nonce lives in the second. Not a consensus path, and not a claim about
    reduced-round SHA-256 — it is a deliberately weak oracle, used to show a scan built on
    this statistic can see a header whose rounds have not finished mixing.
    """
    from models.sha256 import bytes_to_state, compress, midstate, state_to_bytes

    def hash_of(header: BlockHeader) -> int:
        wire = header.serialize()
        mid = bytes_to_state(midstate(wire[:64]))
        tail = pow_h.header_tail_block(wire[64:])
        return int.from_bytes(state_to_bytes(compress(mid, tail, rounds=rounds)), "big")

    return hash_of


def work_bits_of(header: BlockHeader) -> float:
    """log2 of the trials this header's target demands.

    One place, because `difficulty()` takes a *target* and taking nBits instead is off by
    a factor of about 2^168 — the kind of error a log scale hides until it is quoted.
    """
    return math.log2(pow_h.hashes_from_difficulty(pow_h.difficulty(header.target())))


# --- measurement ------------------------------------------------------------------------
@dataclass(frozen=True)
class FieldRun:
    field: str
    height: int
    hashes: int
    batches: int
    batch_size: int
    mean_depth: float
    mean_z: float
    best_depth: float
    batch_best_mean: float
    batch_best_z: float
    expected_batch_best: float
    resolution_bits: float
    space_bits: float
    effective_samples: int
    effective_k: int
    work_bits: float
    seconds: float

    def verdict(self) -> str:
        return "flat" if abs(self.batch_best_z) <= 6.0 else "STRUCTURE"


def scan_field(
    base: BlockHeader,
    field: str,
    *,
    height: int = -1,
    batches: int = 256,
    batch_size: int = 256,
    hash_of: HashFn = real_hash,
) -> FieldRun:
    """Hash batches x batch_size members of one free field; report best-of-k statistics."""
    import time

    family = FAMILIES[field]
    # The families walk consecutive indices, so a run of `count` of them covers exactly
    # min(count, members) distinct headers. That matters for the timestamp field: 65,536
    # samples of a 7,800-value field are 7,800 observations, and calling them 65,536
    # independent ones tightens the standard error by a factor of three out of thin air.
    k_eff = max(2, min(batch_size, family.members))
    batch_best: list[float] = []
    total = 0.0
    n = 0
    best = 0.0
    start = time.perf_counter()
    for b in range(batches):
        row_best = 0.0
        for i in range(batch_size):
            d = depth_bits(hash_of(family.build(base, b * batch_size + i)))
            total += d
            n += 1
            if d > row_best:
                row_best = d
        best = max(best, row_best)
        batch_best.append(row_best)
    elapsed = time.perf_counter() - start
    work_bits = work_bits_of(base)
    n_eff = max(2, min(n, family.members))
    return FieldRun(
        field=field,
        height=height,
        hashes=n,
        batches=batches,
        batch_size=batch_size,
        mean_depth=total / n,
        mean_z=mean_depth_z(total / n, n_eff),
        best_depth=best,
        batch_best_mean=sum(batch_best) / batches,
        batch_best_z=best_of_batch_z(batch_best, batch_size=k_eff),
        expected_batch_best=expected_best_depth_bits(k_eff),
        resolution_bits=resolution_bits(batches=batches, batch_size=k_eff),
        space_bits=math.log2(family.members),
        effective_samples=n_eff,
        effective_k=k_eff,
        work_bits=work_bits,
        seconds=elapsed,
    )


# --- the budget ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Budget:
    height: int
    work_bits: float
    nonce_bits: float
    timestamp_bits: float
    extranonce_bits: float
    version_bits: float
    freedom_bits: float
    freedom_surplus_bits: float
    laptop_seconds: float
    network_seconds: float

    @property
    def nonce_field_only_sufficient(self) -> bool:
        """False is the consensus fact that forces extraNonce to exist at all."""
        return self.nonce_bits >= self.work_bits


def timestamp_freedom_bits() -> float:
    return math.log2(TWO_HOURS_S + MTP_LAG_S)


def headroom_bytes(weight_wu: int) -> int:
    """How many bytes a miner can still add to the coinbase of a block this full.

    Measured on the 15 blocks ahead of the tip on 2026-12-04: 575 to 4,952 bytes. A pool spends
    8 of them, so the constraint on extraNonce is the convention and not the block.
    """
    return max(0, (MAX_BLOCK_WEIGHT_WU - weight_wu) // WU_PER_BASE_BYTE)


def extranonce_freedom_bits(block_weight_wu: int | None = None) -> float:
    """The convention binds long before the block does; report whichever is smaller.

    Without a real block there is no headroom to consult, so the convention is what gets reported.
    """
    if block_weight_wu is None:
        return EXTRANONCE_CONVENTION_BYTES * 8.0
    return min(EXTRANONCE_CONVENTION_BYTES, headroom_bytes(block_weight_wu)) * 8.0


def enumerable_bits(
    *,
    nonce_bits: float = 32.0,
    timestamp_window_s: float = TWO_HOURS_S + MTP_LAG_S,
    extranonce_bits: float = EXTRANONCE_CONVENTION_BYTES * 8.0,
    version_bits: float = 0.0,
) -> float:
    """log2 of the distinct headers a miner may present, field by field.

    Summing in log space is the whole trick: these fields are independent choices, so the
    space multiplies and the bits add. Everything here is in bits already; an earlier
    version of this function took bytes and multiplied by eight a second time.
    """
    return nonce_bits + extranonce_bits + math.log2(timestamp_window_s) + version_bits


def budget(
    base: BlockHeader,
    *,
    height: int = -1,
    laptop_hps: float,
    network_hps: float,
    block_weight_wu: int | None = None,
    version_bits: float = 0.0,
) -> Budget:
    """Freedom against work, with the two rates the brief is written against."""
    work_bits = work_bits_of(base)
    en_bits = extranonce_freedom_bits(block_weight_wu)
    ts_bits = timestamp_freedom_bits()
    freedom = enumerable_bits(
        timestamp_window_s=2.0**ts_bits, extranonce_bits=en_bits, version_bits=version_bits
    )
    return Budget(
        height=height,
        work_bits=work_bits,
        nonce_bits=32.0,
        timestamp_bits=ts_bits,
        extranonce_bits=en_bits,
        version_bits=version_bits,
        freedom_bits=freedom,
        freedom_surplus_bits=freedom - work_bits,
        laptop_seconds=2.0**work_bits / laptop_hps,
        network_seconds=2.0**work_bits / network_hps,
    )


def cherry_picked_z(
    base: BlockHeader, *, pool: int = 65_536, k: int = 32, batches: int = 16
) -> float:
    """z of batches built from the deepest members of a real-hash pool.

    A free field is chosen before hashing; a shortcut would choose it after. This is the same
    statistic fed that second shape, so it has to fire hard. If it does not, every flat verdict
    in the repo is unmeasured rather than negative.
    """
    depths = sorted(
        (depth_bits(FAMILIES["nonce"].build(base, i).hash_int()) for i in range(pool)), reverse=True
    )
    return best_of_batch_z(
        [max(depths[i * k : (i + 1) * k]) for i in range(batches)], batch_size=k
    )


# --- run -----------------------------------------------------------------------------------
TARGET_BLOCK_S = 600.0  # the protocol's nominal pace, used to imply a network rate offline
YEARS_S = 365.25 * 86400.0


def load_fixtures(path: str) -> list[tuple[int, BlockHeader]]:
    import json

    out = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                row = json.loads(line)
                out.append((row["height"], parse_header(bytes.fromhex(row["header"]))))
    return out


def main(*, batches: int = 256, batch_size: int = 256) -> None:
    import os

    from models import pow_harness as _ph

    fixtures = load_fixtures(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "fixtures", "blocks.jsonl"))
    rate = _ph.measure_pow_rate(budget_s=1.0)
    print(f"measured rate here: naive {rate['naive_hps']:.3e} SHA-256d/s, "
          f"midstate {rate['midstate_hps']:.3e} ({rate['midstate_speedup']:.2f}x)")
    laptop_hps = rate["midstate_hps"]

    print("\nfreedom is tries; work is hashes. Both in bits of log2, both rate-free.")
    print("height      work   nonce   tstamp  extranonce  freedom  surplus   own-impl years")
    for height, header in fixtures:
        implied_network_hps = pow_h.hashes_from_difficulty(pow_h.difficulty(header.target())) / TARGET_BLOCK_S
        b = budget(header, height=height, laptop_hps=laptop_hps, network_hps=implied_network_hps)
        print(
            f"{height:>8}  {b.work_bits:6.2f}  {b.nonce_bits:5.1f}  {b.timestamp_bits:6.2f}"
            f"   {b.extranonce_bits:5.0f}    {b.freedom_bits:6.2f}  {b.freedom_surplus_bits:+7.2f}"
            f"   {b.laptop_seconds / YEARS_S:11.3e}"
        )

    print("The years column is rate-dependent and billed at the rate printed above; report.py")
    print("bills the same work against hashlib. The bits either side of it are not rate-dependent.")

    height, newest_header = max(fixtures, key=lambda item: item[0])
    print(
        f"\nbest-of-{batch_size} depth scan on height {height}; null mean "
        f"{expected_best_depth_bits(batch_size):.3f} bits, resolution "
        f"{resolution_bits(batches=batches, batch_size=batch_size):.2f} bits"
    )
    print("field           space  samples  eff_n    mean   mean_z  best/k mean        z  verdict")
    for field in ("nonce", "merkle_root", "timestamp"):
        run = scan_field(newest_header, field, height=height, batches=batches, batch_size=batch_size)
        print(
            f"{run.field:<14} {run.space_bits:6.2f} {run.hashes:8d} {run.effective_samples:6d}"
            f" {run.mean_depth:8.3f} {run.mean_z:8.2f}  {run.batch_best_mean:9.3f}"
            f" {run.batch_best_z:8.2f}  {run.verdict()}"
        )
    print("eff_n is the members the field can supply; the null is divided by that, not by samples.")

    # 64x64 is the size the test suite pins the shallow-round lever to. A max statistic's
    # displacement is k-dependent, so the same family reads -12 here and +5 at 256x256: the
    # design size belongs to the claim, not to whichever run happened to be printed.
    lev_batches, lev_size = 64, 64
    print(
        f"\nplanted levers, {lev_batches} batches x {lev_size}"
        f" (resolution {resolution_bits(batches=lev_batches, batch_size=lev_size):.2f} bits):"
        " a flat verdict above is worth what these can see"
    )
    shallow = scan_field(newest_header, "nonce", height=height, batches=lev_batches,
                         batch_size=lev_size, hash_of=reduced_round_hash(4))
    for label, run in (
        ("nonce, full 64 rounds", scan_field(newest_header, "nonce", height=height,
                                             batches=lev_batches, batch_size=lev_size)),
        ("nonce, 4 tail rounds", shallow),
    ):
        print(
            f"  {label:<22} mean_z {run.mean_z:+7.2f}   best/k mean {run.batch_best_mean:7.3f}"
            f"   z {run.batch_best_z:+7.2f}   {run.verdict()}"
        )
    # Derived from the measured run, not remembered from one: the displacement is k-dependent.
    print(
        f"  the four-round lever fires negative: its best-of-{lev_size} sits "
        f"{shallow.expected_batch_best - shallow.batch_best_mean:.2f} bits *under* the null,"
        "\n  i.e. an unmixed family has no lucky members. Structure, and the wrong sign for a"
        "\n  shortcut — which is why the scan reads both signs and reports them."
    )
    print(
        f"  {'cherry-picked depths':<22} selection on the outcome, 65,536 real hashes, k=32:"
        f" z {cherry_picked_z(newest_header):+7.2f}"
    )


if __name__ == "__main__":
    main()

