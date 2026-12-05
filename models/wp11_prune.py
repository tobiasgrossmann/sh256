"""WP11: work per winner — can a strategy eliminate candidates instead of evaluating them?

Every shortcut conversation ends at the same place: the network's work is ~2^79
compressions per block, so a shortcut is only real if it lowers the number of
compression evaluations needed per valid block. There are two ways to do that and
this module measures the one that had not been measured.

1. Amortise. Do work once and apply it to many candidates. Already measured in
   `pow_harness`: midstate reuse, 1.603x, because 2 of the 3 compressions per
   candidate become 1. Nothing else in a header is shareable.
2. Filter. Compute part of a candidate, discard the unpromising majority, finish only
   the rest. WP7 and WP8 asked whether header *features* predict the PoW value and
   found nothing; what they left open is whether the hash's own intermediate state
   predicts its own output well enough to skip the remainder of the computation.

A filter has a ceiling that does not depend on any property of SHA-256. It can only
skip work that comes after the point where it makes its decision, so everything up to
that point is paid in full for every candidate. Spending `u` of `U` units before
filtering perfectly leaves a cost per winner of `u` against a baseline of `U`: the
ceiling is log2(U/u) bits, independent of the target and of the function. Measuring
the actual leak against that ceiling is the experiment; the ceiling is printed on every
row so a null cannot be mistaken for luck, and so a near-ceiling row at round 63
cannot be mistaken for a shortcut.

The instrument has to be able to see a leak, so the run starts with a deliberately
leaky control hash whose winner predicate is decided by an early round's state. A null
from an instrument that cannot detect the positive is not a result.
"""

from __future__ import annotations

import json
import math
import os
import random
import struct
from dataclasses import dataclass
from typing import Callable, Iterable, Sequence

from models.sha256 import IV, compress, sha256
from models.pow_harness import BlockHeader, parse_header

FIXTURES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "fixtures", "blocks.jsonl")

# A candidate is one 80-byte header. Cost is counted in compression-function
# evaluations, the only currency the network spends.
UNITS_NAIVE = 3     # inner: 80 bytes pads to 2 blocks; outer: 32 bytes pads to 1 block
UNITS_MIDSTATE = 2  # the inner first block is computed once per template

DEFAULT_CHECKPOINTS = (1, 2, 4, 8, 16, 32, 48, 63)
DEFAULT_CANDIDATES = 1 << 16
DEFAULT_DEPTH = 8  # toy depth: one winner per 256 candidates, so there are winners
SEED = 0x5EED


# --------------------------------------------------------------------------- cost

def units_per_candidate() -> dict:
    """Blocks per candidate, derived from the padding rule rather than assumed.

    The ceiling on any filter is a statement about units, so the unit count has to
    come out of the padding arithmetic.
    """
    from models.sha256 import BLOCK_BYTES, _pad

    def blocks(n: int) -> int:
        return len(_pad(b"\x00" * n)) // BLOCK_BYTES

    inner, outer = blocks(80), blocks(32)
    return {
        "inner_blocks": inner,
        "outer_blocks": outer,
        "naive": inner + outer,
        "midstate": 1 + outer,
        "shareable_blocks": inner - 1,
    }


def ceiling_bits(units_total: float, units_before_filter: float) -> float:
    """Bits saved by a filter that is perfect, given what it must pay first.

    A filter deciding after `u` of `U` units can drop the remaining U-u for every
    loser. At target density p the cost per winner is u/p against a baseline of U/p,
    so the saving is log2(U/u) — independent of p, independent of SHA-256.
    """
    if not 0 < units_before_filter <= units_total:
        raise ValueError("a filter point has to be inside the computation")
    return math.log2(units_total / units_before_filter)


def work_ratio(*, units_before: float, units_after: float, keep: float, retain: float) -> float:
    """Cost per winner relative to baseline, at one operating point.

    keep = fraction of candidates the filter passes, retain = fraction of winners it
    passes. An uninformative filter has retain == keep, which is minimised at keep = 1
    and gives a ratio of exactly 1: the trivial line, which is the null hypothesis.
    """
    if keep <= 0 or retain <= 0:
        return float("inf")
    return (units_before + units_after * keep) / retain / (units_before + units_after)


def bits_saved(**kw) -> float:
    r = work_ratio(**kw)
    return -math.log2(r) if 0 < r < float("inf") else float("-inf")


# ------------------------------------------------------------------- candidate walk

def templates(path: str = FIXTURES, limit: int = 8) -> list[BlockHeader]:
    """Real block headers from the checked-in fixtures, used as mining templates."""
    out: list[BlockHeader] = []
    with open(path) as fh:
        for line in fh:
            out.append(parse_header(bytes.fromhex(json.loads(line)["header"])))
            if len(out) >= limit:
                break
    if not out:
        raise ValueError(f"no headers in {path}")
    return out


def candidate_headers(base: BlockHeader, count: int, *, start_nonce: int = 0) -> Iterable[bytes]:
    """`count` headers differing only in the nonce: what a miner's sweep actually is."""
    wire = bytearray(base.serialize())
    for i in range(count):
        struct.pack_into("<I", wire, 76, (start_nonce + i) & 0xFFFFFFFF)
        yield bytes(wire)


def predicate_bit(digest: bytes, depth: int) -> bool:
    """The PoW test at a toy depth: little-endian value below 2**(256-depth)."""
    if not 1 <= depth <= 256:
        raise ValueError(f"depth out of range: {depth}")
    return int.from_bytes(digest, "little") < (1 << (256 - depth))


def outer_block(outer_input: bytes) -> bytes:
    """The single 64-byte block the outer compression sees.

    `sha256` on a 32-byte input produces exactly this; a test says so, because the
    filter is measured on this block and has to be measured on the real path.
    """
    if len(outer_input) != 32:
        raise ValueError(f"outer input must be 32 bytes, got {len(outer_input)}")
    return outer_input + b"\x80" + b"\x00" * 23 + struct.pack(">Q", 256)


def outer_round_states(outer_input: bytes, checkpoints: Sequence[int]) -> dict[int, tuple[int, ...]]:
    """State of the outer compression at each checkpoint, in one pass.

    Reads the state of the function the known-answer tests validate, not of a copy.
    """
    _, history = compress(tuple(IV), outer_block(outer_input), trace=True)
    return {r: history[r - 1] for r in set(checkpoints)}


def leaky_digest(outer_input: bytes, leak_round: int) -> bytes:
    """Control hash: the output's decisive word is lifted out of `leak_round`.

    The PoW comparison reads the digest as a little-endian integer, so the byte that
    decides a win is digest[31]. The leak is planted there — little-endian, so the
    word's most significant byte lands in that slot and the predicate becomes
    monotone in a round's state word. That is exactly the leak SHA-256 is being
    tested for, and it is deliberately not secure. Only the output is touched, so the
    internal states are the ones `outer_round_states` returns and the leak is visible
    to the same scores the real hash is scored on.
    """
    if not 1 <= leak_round <= 64:
        raise ValueError(f"leak_round out of range: {leak_round}")
    _, history = compress(tuple(IV), outer_block(outer_input), trace=True)
    return struct.pack(">7I", *history[-1][:7]) + struct.pack(
        "<I", history[leak_round - 1][0]
    )


# ------------------------------------------------------------------------ the scan

@dataclass(frozen=True)
class Row:
    rounds: int            # rounds of the outer compression paid before deciding
    depth: int
    candidates: int
    winners: int
    bits: float            # best achieved bits saved
    ceiling: float         # bits a perfect filter could save deciding here
    keep: float            # operating point that achieved it
    retain: float
    max_auc_dev: float     # best single-word predictor: max |AUC - 0.5|
    null_auc_sd: float     # exact sd of that statistic under the null
    leaky: bool = False

    def __str__(self) -> str:
        return (
            f"r={self.rounds:>2}  winners={self.winners:>4}/{self.candidates}  "
            f"bits={self.bits:+8.4f}  ceiling={self.ceiling:6.4f}  "
            f"keep/retain={self.keep:.4f}/{self.retain:.3f}  "
            f"|AUC-0.5|={self.max_auc_dev:.5f}+-{self.null_auc_sd:.5f}"
        )


def auc(scores: Sequence[int], wins: Sequence[int]) -> float:
    """Mann-Whitney AUC: P(a random winner outscores a random loser)."""
    pos = sorted(s for s, w in zip(scores, wins) if w)
    neg = sorted(s for s, w in zip(scores, wins) if not w)
    if not pos or not neg:
        return float("nan")
    total = 0.0
    for s in pos:
        lo, hi = _bisect(neg, s), _bisect(neg, s, right=True)
        total += lo + (hi - lo) * 0.5
    return total / (len(pos) * len(neg))


def _bisect(a: list[int], x: int, *, right: bool = False) -> int:
    lo, hi = 0, len(a)
    while lo < hi:
        mid = (lo + hi) // 2
        if a[mid] < x or (right and a[mid] == x):
            lo = mid + 1
        else:
            hi = mid
    return lo


def null_auc_sd(winners: int, losers: int) -> float:
    """Exact standard deviation of the Mann-Whitney statistic under the null."""
    n1, n2 = winners, losers
    if n1 <= 0 or n2 <= 0:
        return float("nan")
    return math.sqrt((n1 + n2 + 1) / (12.0 * n1 * n2))


def _cut_points(winners: int, n: int) -> list[int]:
    """Operating points to try: keep only the winners, up through keeping everything."""
    pts = {winners, winners * 4, winners * 32, n // 8, n // 2, n}
    return sorted({max(1, min(n, p)) for p in pts})


def scored(
    blocks: list[bytes],
    *,
    depth: int,
    checkpoints: Sequence[int],
    digest_of: Callable[[bytes], bytes] = sha256,
) -> tuple[list[int], list[dict[int, tuple[int, ...]]]]:
    """Win/lose label and checkpoint states for each candidate. The expensive part."""
    wins = [1 if predicate_bit(digest_of(b), depth) else 0 for b in blocks]
    states = [outer_round_states(b, checkpoints) for b in blocks]
    return wins, states


def best_row(
    r: int,
    wins: list[int],
    states: list[dict[int, tuple[int, ...]]],
    *,
    units_before_outer: float,
    depth: int = -1,
    leaky: bool = False,
) -> Row:
    """The best operating point at checkpoint `r`, plus the best predictor's AUC."""
    n = len(wins)
    w = sum(wins)
    paid = units_before_outer + r / 64.0
    left = 1.0 - r / 64.0
    best = (-float("inf"), 1.0, 1.0)
    max_dev = 0.0
    for word in range(8):
        scores = [st[r][word] for st in states]
        max_dev = max(max_dev, abs(auc(scores, wins) - 0.5))
        # Both directions: a distinguisher can as easily put winners low as high.
        desc = sorted(zip(scores, wins), key=lambda t: -t[0])
        for order in (desc, desc[::-1]):
            for cut in _cut_points(w, n):
                kept = order[:cut]
                retained = sum(kw for _, kw in kept)
                if retained < w:
                    continue  # a filter that loses a winner is not a filter
                b = bits_saved(
                    units_before=paid,
                    units_after=left,
                    keep=cut / n,
                    retain=retained / w,
                )
                if b > best[0]:
                    best = (b, cut / n, retained / w)
    return Row(
        rounds=r,
        depth=depth,
        candidates=n,
        winners=w,
        bits=best[0],
        ceiling=ceiling_bits(units_before_outer + 1.0, paid),
        keep=best[1],
        retain=best[2],
        max_auc_dev=max_dev,
        null_auc_sd=null_auc_sd(w, n - w),
        leaky=leaky,
    )


def scan(
    blocks: list[bytes],
    *,
    depth: int = DEFAULT_DEPTH,
    checkpoints: Sequence[int] = DEFAULT_CHECKPOINTS,
    digest_of: Callable[[bytes], bytes] = sha256,
    units_before_outer: float = 1.0,
    leaky: bool = False,
) -> list[Row]:
    """Filter effectiveness at each checkpoint, in bits of work saved.

    `blocks` are the inputs to the compression being filtered — for a real candidate
    that is the inner digest. At each checkpoint every one of the eight state words is
    used as a predictor of "this candidate wins", in both directions; the best
    operating point that keeps all the winners is reported as bits saved, beside the
    ceiling a perfect filter would reach deciding at that same round.

    `units_before_outer` is what a candidate already costs before the outer
    compression starts (1.0 on the midstate path, 2.0 naively).
    """
    wins, states = scored(blocks, depth=depth, checkpoints=checkpoints, digest_of=digest_of)
    return [
        best_row(r, wins, states, units_before_outer=units_before_outer, depth=depth, leaky=leaky)
        for r in checkpoints
    ]


def permutation_floor(
    wins: list[int],
    states: list[dict[int, tuple[int, ...]]],
    checkpoints: Sequence[int],
    *,
    trials: int = 8,
    units_before_outer: float = 1.0,
    rng: random.Random | None = None,
) -> list[Row]:
    """What the same instrument reports when the labels carry no information.

    Shuffling the win labels keeps the candidate scores and their correlation
    structure but destroys any relation to the predicate, so the best gain over 8
    words, 2 directions and 6 operating points is the multiple-comparisons noise the
    real scan is competing with. A measured positive has to clear this, not zero.
    """
    rng = rng or random.Random(SEED)
    labels = wins[:]
    out: list[Row] = []
    for r in checkpoints:
        best: Row | None = None
        for _ in range(trials):
            rng.shuffle(labels)
            row = best_row(r, labels, states, units_before_outer=units_before_outer, depth=0)
            if best is None or row.bits > best.bits:
                best = row
        assert best is not None
        out.append(best)
    return out


def outer_inputs(headers: Iterable[bytes]) -> list[bytes]:
    """Inner digests of candidate headers: the outer compression's input."""
    return [sha256(h) for h in headers]


# --------------------------------------------------------------------------- main

def main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidates", type=int, default=DEFAULT_CANDIDATES)
    ap.add_argument("--depth", type=int, default=DEFAULT_DEPTH)
    ap.add_argument("--rounds", type=int, nargs="+", default=list(DEFAULT_CHECKPOINTS))
    ap.add_argument("--templates", type=int, default=2)
    args = ap.parse_args(argv)

    acct = units_per_candidate()
    print("WP11 work per winner\n")
    print(
        f"units per candidate: naive {acct['naive']}, midstate {acct['midstate']} "
        f"({acct['shareable_blocks']} inner block shared per template)"
    )
    print(
        "ceiling for a filter deciding after the inner hash, perfect: "
        f"{ceiling_bits(acct['midstate'], 1):.3f} bits "
        f"(naive path: {ceiling_bits(acct['naive'], 1):.3f})\n"
    )

    bases = templates(limit=args.templates)
    per = max(1, args.candidates // len(bases))
    headers = [h for base in bases for h in candidate_headers(base, per)]
    ins = outer_inputs(headers)
    print(f"candidates {len(ins)} from {len(bases)} real headers, depth {args.depth}")

    print("\ncontrol: a hash whose winner is decided at round 4 (must show a large saving)")
    for row in scan(ins[: max(512, len(ins) // 16)], depth=args.depth,
                    checkpoints=args.rounds, digest_of=lambda b: leaky_digest(b, 4),
                    leaky=True):
        print("  " + str(row))

    print("\nSHA-256 outer compression, midstate path (units_before_outer = 1)")
    wins, states = scored(ins, depth=args.depth, checkpoints=args.rounds)
    for r in args.rounds:
        row = best_row(r, wins, states, units_before_outer=1.0, depth=args.depth)
        print("  " + str(row))
    print("  noise floor for the same search with the winner labels shuffled:")
    for row in permutation_floor(wins, states, args.rounds, units_before_outer=1.0):
        print("  " + str(row))

    print("\nA high-r row can have AUC near 1 for the trivial reason that the state then")
    print("determines the output; the bits column prices that, because the work is already")
    print("spent. Any shortcut has to show up at a low r, where almost nothing is spent,")
    print("and clear the shuffled-label floor. report.py prints the gap this would have to")
    print("close; a filter's whole budget is the ceiling in the r=1 row.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
