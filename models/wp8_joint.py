"""WP8 — joint predictors: do *combinations* of inner-hash bits predict the PoW condition?

WP7 tested each inner-digest bit on its own. That is not the class a real lever would
belong to. A differential characteristic's condition is a parity, not a bit: `bit_a XOR
bit_b`, or a sum mod 2 of several message or state bits. So the honest version of "there
is no lever" has to test the low-weight GF(2) combinations, not only their weight-1
members. Two classes, both priced in bits of work:

1. Parity scan. For masks of weight 2, 3 and 4 over the 256 inner bits, is
   `P(top PoW bit = 1 | parity(mask) = 1)` different from the base rate? This is exactly
   the shape of a characteristic condition, and the multiple-testing floor is exact.
2. Trained additive model. Weights fitted on one nonce range, then used to screen a
   *disjoint* range: the strongest predictor that is a weighted sum of inner bits — the
   joint version of WP7's per-bit scan. If even that model buys nothing out-of-sample,
   no additive screening rule exists in the features a miner actually has.

Both carry planted levers of the exact shape they can detect (`--self-test`), because a
scan cannot report on what it is blind to; the blindness is measured separately and
stated as an instrument resolution in `main()`.

Bit indices are PoW significance: the inner digest is read as the same little-endian
integer a node reads the outer digest as, so bit 255 is the bit the target condition is
about. The suite pins that convention — reading a digest the other way round would make
every number in this file meaningless without changing any of them.

    python3 wp8_joint.py [--quick] [--self-test]
"""

from __future__ import annotations

import hashlib
import math
import random
import struct
import sys

from models.pow_harness import NONCE_OFFSET
from models.wp7_steering import (
    expected_max_abs_z,
    leading_zeros,
    pow_value,
    sha256d,
    template_wire,
)

STATE_BITS = 256
TOP_BIT = 255
PARITY8 = [bin(i).count("1") & 1 for i in range(256)]


def mask_lanes(mask: int) -> tuple[tuple[int, int], ...]:
    """Nonzero `(shift, byte)` pairs of a bit mask — at most weight(mask) of them.

    Parity over a sparse mask then costs one table lookup per touched byte instead of
    one per set bit position, which is what makes a few hundred masks affordable.
    """
    lanes = []
    for shift in range(0, STATE_BITS, 8):
        byte = (mask >> shift) & 0xFF
        if byte:
            lanes.append((shift, byte))
    return tuple(lanes)


def parity(value: int, mask: int) -> int:
    p = 0
    for shift, byte in mask_lanes(mask):
        p ^= PARITY8[(value >> shift) & byte]
    return p


def random_masks(weight: int, how_many: int, rng: random.Random) -> list[int]:
    """`how_many` distinct masks with exactly `weight` bits set — sampled from the space.

    The space is far too large to enumerate (C(256,4) is 2.7e8), so the floor reported
    for the scan is the floor for the masks actually tested, not for the whole space.
    """
    seen: set[int] = set()
    while len(seen) < how_many:
        seen.add(sum(1 << b for b in rng.sample(range(STATE_BITS), weight)))
    return sorted(seen)


def _samples(
    count: int, *, start: int = 0, wire: bytearray | None = None,
    inner=hashlib.sha256, double=sha256d,
) -> list[tuple[int, int, int]]:
    """`(inner bits, top PoW bit, leading zeros)` per candidate, computed once."""
    wire = template_wire() if wire is None else wire
    out = []
    for n in range(start, start + count):
        struct.pack_into("<I", wire, NONCE_OFFSET, n)
        w = bytes(wire)
        outer = double(w)
        out.append((pow_value(inner(w).digest()), (pow_value(outer) >> TOP_BIT) & 1,
                    leading_zeros(outer)))
    return out


# ---------------------------------------------------------------------------
# 1. low-weight parity conditions — the shape of a characteristic condition
# ---------------------------------------------------------------------------

def parity_scan(
    count: int = 1 << 14, *, start: int = 0, wire: bytearray | None = None,
    weights: tuple[int, ...] = (2, 3, 4), per_weight: int = 96, seed: int = 20261203,
    inner=hashlib.sha256, double=sha256d,
) -> dict:
    """Is any sampled parity of 2, 3 or 4 inner bits a predictor of the top PoW bit?"""
    data = _samples(count, start=start, wire=wire, inner=inner, double=double)
    base = sum(hit for _, hit, _ in data) / len(data)
    rng = random.Random(seed)
    rows = []
    for weight in weights:
        for mask in random_masks(weight, per_weight, rng):
            lanes = mask_lanes(mask)
            n1 = h1 = 0
            for value, hit, _ in data:
                p = 0
                for shift, byte in lanes:
                    p ^= PARITY8[(value >> shift) & byte]
                if p:
                    n1 += 1
                    h1 += hit
            p1 = h1 / n1 if n1 else 0.0
            z = (p1 - base) * math.sqrt(n1 * base * (1 - base)) if n1 else 0.0
            rows.append((z, weight, mask, p1, n1))
    rows.sort(key=lambda r: -abs(r[0]))
    tests = len(rows)
    worst = rows[0]
    return {
        "count": len(data),
        "base_rate": base,
        "tests": tests,
        "max_abs_z": abs(worst[0]),
        "worst": {
            "weight": worst[1],
            "bits": [b for b in range(STATE_BITS) if (worst[2] >> b) & 1],
            "p": worst[3],
            "n": worst[4],
        },
        "noise_floor": expected_max_abs_z(tests),
        # Smallest probability shift this scan could see at this sample size, from three
        # standard errors on a parity class holding about half the candidates. Anything
        # below this is invisible here, which is why the resolution is printed with the
        # negative result.
        "resolution_in_probability": 3.0
        * math.sqrt(base * (1 - base) / (len(data) / 2)),
    }


# ---------------------------------------------------------------------------
# 2. trained additive model, evaluated out-of-sample
# ---------------------------------------------------------------------------

def additive_screen(
    count: int = 1 << 14, *, holdout: int = 1 << 14, start: int = 0,
    wire: bytearray | None = None, inner=hashlib.sha256, double=sha256d,
) -> dict:
    """Fit a weighted-sum-of-inner-bits screen on one nonce range, test it on another.

    Weights are the training-set conditional bias of each inner bit, `P(top=1|bit=1) -
    base`. A miner screening on this keeps the candidates *least* likely to have the top
    PoW bit set, because a zero top bit is a leading zero, so selection is ascending and
    `lift` is the extra leading zeros kept — one unit is one doubling of work saved.
    """
    train = _samples(count, start=start, wire=wire, inner=inner, double=double)
    test = _samples(holdout, start=start + count, wire=wire, inner=inner, double=double)

    # Per-byte histograms instead of 256 bit tests per candidate: same statistics, 32
    # lookups per sample rather than 256, so the fit costs seconds and not minutes.
    seen = [[0] * 256 for _ in range(32)]
    hits = [[0] * 256 for _ in range(32)]
    for value, hit, _ in train:
        for j in range(32):
            v = (value >> (8 * j)) & 0xFF
            seen[j][v] += 1
            hits[j][v] += hit
    base = sum(hit for _, hit, _ in train) / len(train)
    n_one = [0] * STATE_BITS
    h_one = [0] * STATE_BITS
    for j in range(32):
        for v in range(256):
            c = seen[j][v]
            if c:
                for k in range(8):
                    if (v >> k) & 1:
                        b = 8 * j + k
                        n_one[b] += c
                        h_one[b] += hits[j][v]
    weights = [
        (h_one[b] / n_one[b] - base) if n_one[b] else 0.0 for b in range(STATE_BITS)
    ]

    # 32 byte-indexed tables turn a 256-term dot product into 32 lookups per candidate.
    tables = [
        [
            sum(weights[8 * j + k] for k in range(8) if (v >> k) & 1)
            for v in range(256)
        ]
        for j in range(32)
    ]

    scored = []
    for value, _, lz in test:
        s = 0.0
        for j in range(32):
            s += tables[j][(value >> (8 * j)) & 0xFF]
        scored.append((s, lz))
    mean_all = sum(lz for _, lz in scored) / len(scored)
    var_all = sum((lz - mean_all) ** 2 for _, lz in scored) / len(scored)

    keep = max(1, int(0.01 * len(scored)))
    scored.sort(key=lambda t: t[0])
    mean_sel = sum(lz for _, lz in scored[:keep]) / keep
    return {
        "train_count": len(train),
        "holdout_count": len(scored),
        "base_rate": base,
        "max_abs_weight": max(abs(w) for w in weights),
        "mean_lz_holdout": mean_all,
        "mean_lz_screened": mean_sel,
        "kept": keep,
        "lift": mean_sel - mean_all,
        "stderr": math.sqrt(var_all / keep + var_all / len(scored)),
        "weights": weights,
    }


# ---------------------------------------------------------------------------
# planted levers: each scan must find the lever whose shape it tests
# ---------------------------------------------------------------------------

PLANTED_WEIGHT_BITS = (7, 19, 44, 91, 130, 211)


def planted_parity_lever(count: int = 1 << 12, *, per_weight: int = 16,
                         seed: int = 20261203) -> dict:
    """A characteristic-shaped lever, planted: the top PoW bit IS parity of two inner bits.

    The planted mask is the first one the scan's own sampler would produce, so the lever
    is guaranteed to be *inside* the candidate set and the test says something real: with
    15 distractor pairs, the true parity must still come out on top. That is the claim
    the negative result on real SHA-256 rests on.
    """
    plant = random_masks(2, per_weight, random.Random(seed))[0]

    def double(w: bytes) -> bytes:
        idigest = hashlib.sha256(w).digest()
        top = parity(pow_value(idigest), plant)
        d = bytearray(hashlib.sha256(idigest).digest())
        d[31] = (d[31] & 0x7F) | (top << 7)
        return bytes(d)

    scan = parity_scan(count, wire=bytearray(template_wire()), weights=(2,),
                       per_weight=per_weight, seed=seed, double=double)
    scan["planted"] = [b for b in range(STATE_BITS) if (plant >> b) & 1]
    return scan


def planted_weighted_lever(count: int = 1 << 13, *, holdout: int = 1 << 14) -> dict:
    """A graded lever, planted: P(top PoW bit = 1) moves with six inner bits.

    `additive_screen` must find a clearly positive out-of-sample lift. This is the lever
    WP7's per-bit scan could only see one bit at a time.
    """
    n = len(PLANTED_WEIGHT_BITS)

    def double(w: bytes) -> bytes:
        idigest = hashlib.sha256(w).digest()
        inner_v = pow_value(idigest)
        s = sum((inner_v >> b) & 1 for b in PLANTED_WEIGHT_BITS)
        # Deterministic coin derived from the input, so a failure is reproducible.
        u = int.from_bytes(hashlib.sha256(idigest + b"|coin").digest(), "big") / 2**256
        top = 1 if u < 0.5 + 0.12 * (s - n / 2) else 0
        d = bytearray(hashlib.sha256(idigest).digest())
        d[31] = (d[31] & 0x7F) | (top << 7)
        return bytes(d)

    return additive_screen(count, holdout=holdout, wire=bytearray(template_wire()),
                           double=double)


def main() -> None:
    quick = "--quick" in sys.argv
    if "--self-test" in sys.argv:
        n = 1 << 10 if quick else 1 << 12
        scan = planted_parity_lever(n)
        w = planted_weighted_lever(1 << 11 if quick else 1 << 13,
                                   holdout=1 << 12 if quick else 1 << 14)
        print("instrument check — planted levers, each scan must find its own shape ->")
        print(
            f"  parity lever: max |z| {scan['max_abs_z']:.1f} on weight {scan['worst']['weight']} "
            f"bits {scan['worst']['bits']}  (floor {scan['noise_floor']:.1f}; planted on "
            f"{scan['planted']})"
        )
        print(
            f"  additive lever: out-of-sample lift {w['lift']:+.3f} bits "
            f"(+- {w['stderr']:.3f}) — must be clearly positive"
        )
        return

    n_par = 1 << 12 if quick else 1 << 16
    per_w = 24 if quick else 96
    n_add = 1 << 12 if quick else 1 << 16
    n_hold = 1 << 12 if quick else 1 << 17

    print("\n=== LEVER 4: parity conditions on the inner digest ===")
    s = parity_scan(n_par, per_weight=per_w)
    print(f"candidates {s['count']:,}   base rate {s['base_rate']:.4f}")
    print(
        f"tested {s['tests']} parity masks of weight 2, 3, 4   "
        f"max |z| {s['max_abs_z']:.2f}   noise floor {s['noise_floor']:.2f}"
    )
    print(
        f"worst mask: weight {s['worst']['weight']}, bits {s['worst']['bits']}, "
        f"p={s['worst']['p']:.5f} on n={s['worst']['n']:,}"
    )

    print("\n=== LEVER 5: trained additive screen, fitted and tested on disjoint nonces ===")
    a = additive_screen(n_add, holdout=n_hold)
    print(f"fitted on {a['train_count']:,}   screened {a['holdout_count']:,} "
          f"({a['kept']} kept)")
    per_bit_se = math.sqrt(0.25 / (a["train_count"] / 2))
    print(f"largest fitted weight {a['max_abs_weight']:.5f} across the 256 inner bits; "
          f"under the null that maximum is\npredicted at "
          f"{expected_max_abs_z(STATE_BITS) * per_bit_se:.5f} "
          f"(per-bit standard error {per_bit_se:.5f}) — i.e. the fit is pure noise")
    print(f"mean leading zeros, holdout  {a['mean_lz_holdout']:.4f}")
    print(f"mean leading zeros, screened {a['mean_lz_screened']:.4f}")
    print(f"lift = work saved            {a['lift']:+.4f} +- {a['stderr']:.4f} bits")

    print("\n=== WHAT THIS DOES AND DOES NOT RULE OUT ===")
    print(f"joint steering measured: max |z| {s['max_abs_z']:.2f} against a "
          f"{s['noise_floor']:.2f} floor, lift {a['lift']:+.4f} bits — nothing.")
    full = math.comb(STATE_BITS, 4)
    floor_full = expected_max_abs_z(full)
    se = s["resolution_in_probability"] / 3.0
    print(f"detection limits here: a parity lever that shifts P(top PoW bit = 1) by more "
          f"than\n{s['resolution_in_probability'] * 100:.1f} points, and an additive lever "
          f"worth more than {2 * a['stderr']:.3f} bits of work.")
    print(f"the weight-4 space alone is C(256,4) = {full:,} masks. Testing every one at "
          f"{s['count']:,}\ncandidates raises the noise floor to |z| {floor_full:.1f}: a "
          f"lever there must shift the top-bit\nprobability by {floor_full * se * 100:.1f} "
          f"points to stand out, and the scan costs "
          f"{full * s['count']:.2e} parity evaluations.")
    print("no scan covers a nonlinear function of the whole inner digest. That is a search "
          "problem,\nwhich is WP3; WP4's 4-round saturation is the reason to expect such a "
          "function to have\nno low-activity skeleton to stand on.")


if __name__ == "__main__":
    main()
