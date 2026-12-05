"""WP7 — steering search: does anything predict a block header's own PoW value?

Mining does not ask for a preimage. It asks for a digest *in a range*, which means a
shortcut does not have to invert SHA-256 — it only has to be a predictor. Even a
one-bit predictor is worth a factor of two to the whole network. That makes the
question cheap to test empirically, and this module tests the four predictor ideas
that look plausible from the outside:

1. Pre-filter on the inner hash. Bitcoin verifies `SHA256(SHA256(header)) < target`.
   The inner stage costs half as much, so if the inner digest's bit pattern told you
   anything about the outer digest's leading zeros, you would screen candidates
   cheaply and pay the second hash only for the promising ones. Measured: lift in
   expected leading zeros, with an error bar, and the implied bits of work saved.
2. Per-bit conditional scan. All 256 bits of the inner digest used as predictors of
   the top bit of the PoW value, with z-scores. A real lever shows up as a huge
   |z| on some bit; noise shows up as max|z| around 3 over 256 tests.
3. Sequential structure. Nonces are tried in order, so if `lz(n)` were correlated
   with `lz(n+1)` you could extrapolate instead of hashing. Lag-1 autocorrelation.
4. Uniformity of the mining predicate itself, as a control: a chi-square check of the
   leading-zero histogram against the geometric distribution. If this failed, nothing
   else in this file would mean anything.

`--self-test` plants a known predictor into a fake hash function and confirms the
scan finds it. Without that, "we found no lever" is unfalsifiable.

The scan runs on `hashlib` deliberately: 2^20 double hashes through the teaching
implementation takes minutes, and `tests/test_sha256.py` already proves both compute
the same function.

    python3 wp7_steering.py [--quick] [--self-test] [--count N]
"""

from __future__ import annotations

import hashlib
import math
import struct
import sys

from models.pow_harness import GENESIS_BITS, NONCE_OFFSET, BlockHeader

CHI2_DF11_95PCT = 19.68  # critical value, 11 degrees of freedom, 5% tail


def pow_value(digest: bytes) -> int:
    """The integer a node compares against the target: SHA-256d read little-endian."""
    return int.from_bytes(digest, "little")


def leading_zeros(digest: bytes) -> int:
    """Leading zero bits of the PoW value — one unit of this is one doubling of work."""
    v = pow_value(digest)
    return 256 - v.bit_length() if v else 256


def template_wire(template: BlockHeader | None = None) -> bytearray:
    h = template or BlockHeader(1, "00" * 32, "11" * 32, 0, GENESIS_BITS, 0)
    return bytearray(h.serialize())


def sha256d(wire: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(wire).digest()).digest()


# ---------------------------------------------------------------------------
# 4. control: is the mining predicate uniform?
# ---------------------------------------------------------------------------

def leading_zero_histogram(
    count: int, *, start: int = 0, wire: bytearray | None = None, double=sha256d
) -> dict:
    bins: dict[int, int] = {}
    wire = template_wire() if wire is None else wire
    total = 0
    s = 0.0
    s2 = 0.0
    for n in range(start, start + count):
        struct.pack_into("<I", wire, NONCE_OFFSET, n)
        lz = leading_zeros(double(bytes(wire)))
        bins[lz] = bins.get(lz, 0) + 1
        total += 1
        s += lz
        s2 += lz * lz
    mean = s / total
    var = s2 / total - mean * mean
    return {"bins": bins, "count": total, "mean": mean, "var": var}


def uniformity_test(count: int = 1 << 17, *, top_bins: int = 11, **kw) -> dict:
    """Chi-square of the leading-zero histogram against P(lz = k) = 2^-(k+1).

    Bins beyond `top_bins` are collapsed so every expected count stays above ~30;
    a chi-square with tiny expected counts rejects for the wrong reason.
    """
    h = leading_zero_histogram(count, **kw)
    chi2 = 0.0
    rest = h["count"]
    for k in range(top_bins + 1):
        exp = count / 2 ** (k + 1) if k < top_bins else count / 2**top_bins
        obs = rest if k == top_bins else h["bins"].get(k, 0)
        rest -= h["bins"].get(k, 0)
        chi2 += (obs - exp) ** 2 / exp
    verdict = "uniform" if chi2 < CHI2_DF11_95PCT else "NOT UNIFORM — investigate"
    return {
        "chi2": chi2,
        "critical": CHI2_DF11_95PCT,
        "verdict": verdict,
        "mean_lz": h["mean"],
        "mean_lz_expected": 1.0 - 2.0 ** (-top_bins),
        "var_lz": h["var"],
        "count": count,
    }


# ---------------------------------------------------------------------------
# 1. inner-hash pre-filter
# ---------------------------------------------------------------------------

def steering_lift(
    count: int = 1 << 20,
    *,
    start: int = 0,
    wire: bytearray | None = None,
    inner=hashlib.sha256,
    double=sha256d,
) -> dict:
    """Does ranking candidates by the inner digest's leading zeros buy anything?

    `lift` is the excess expected leading zeros of the outer digest among the top 1%
    of candidates ranked by inner leading zeros, versus all candidates. One unit of
    lift is one bit of mining work saved, so `lift` *is* the answer to the question.
    """
    wire = template_wire() if wire is None else wire
    by_inner: dict[int, list[float]] = {}
    n_all = 0
    s_all = 0.0
    s2_all = 0.0
    for n in range(start, start + count):
        struct.pack_into("<I", wire, NONCE_OFFSET, n)
        w = bytes(wire)
        ilz = leading_zeros(inner(w).digest())
        olz = leading_zeros(double(w))
        slot = by_inner.setdefault(ilz, [0.0, 0.0, 0.0])
        slot[0] += 1
        slot[1] += olz
        slot[2] += olz * olz
        n_all += 1
        s_all += olz
        s2_all += olz * olz

    mean_all = s_all / n_all
    var_all = s2_all / n_all - mean_all * mean_all

    # Top 1% by inner leading zeros: the screening rule an attacker would use.
    ranked = sorted(by_inner, reverse=True)
    want = 0.01 * n_all
    got = 0.0
    s_sel = 0.0
    s2_sel = 0.0
    for ilz in ranked:
        c, s, s2 = by_inner[ilz]
        take = min(c, want - got)
        if take <= 0:
            break
        got += take
        s_sel += s * (take / c)
        s2_sel += s2 * (take / c)
    mean_sel = s_sel / got
    stderr = math.sqrt(var_all / got + var_all / n_all)
    return {
        "count": n_all,
        "mean_lz_all": mean_all,
        "mean_lz_top1pct": mean_sel,
        "lift": mean_sel - mean_all,
        "stderr": stderr,
        "bits_of_work_saved": mean_sel - mean_all,
    }


# ---------------------------------------------------------------------------
# 2. every inner bit as a predictor of the top PoW bit
# ---------------------------------------------------------------------------

def bit_conditional_scan(count: int = 1 << 18, *, start: int = 0,
                         wire: bytearray | None = None,
                         inner=hashlib.sha256, double=sha256d) -> dict:
    """P(top PoW bit = 1 | inner byte b has value v), for all 32 bytes of the inner digest."""
    wire = template_wire() if wire is None else wire
    all_h = [[0] * 256 for _ in range(32)]
    hit_h = [[0] * 256 for _ in range(32)]
    hits = 0
    for n in range(start, start + count):
        struct.pack_into("<I", wire, NONCE_OFFSET, n)
        w = bytes(wire)
        inner_d = inner(w).digest()
        hit = (pow_value(double(w)) >> 255) & 1
        hits += hit
        for b, v in enumerate(inner_d):
            all_h[b][v] += 1
            if hit:
                hit_h[b][v] += 1

    base = hits / count
    worst = (0.0, None)
    rows = []
    for b in range(32):
        for bit in range(8):
            n1 = a1 = h1 = 0
            for v in range(256):
                if (v >> bit) & 1:
                    n1 += all_h[b][v]
                    h1 += hit_h[b][v]
            p = h1 / n1 if n1 else 0.0
            z = (p - base) * math.sqrt(n1 * base * (1 - base)) if n1 else 0.0
            if abs(z) > abs(worst[0]):
                worst = (z, (b, bit, p))
            rows.append((b, bit, p, z))
    return {
        "count": count,
        "base_rate": base,
        "tests": len(rows),
        "max_abs_z": abs(worst[0]),
        "worst": worst[1],
        "expected_max_abs_z_under_null": expected_max_abs_z(len(rows)),
    }


def expected_max_abs_z(tests: int) -> float:
    """Approximate E[max |z|] over `tests` independent standard normals: the noise floor."""
    return math.sqrt(2 * math.log(tests))


# ---------------------------------------------------------------------------
# 3. sequential structure
# ---------------------------------------------------------------------------

def sequence_autocorrelation(count: int = 1 << 19, *, start: int = 0,
                             wire: bytearray | None = None,
                             double=sha256d) -> dict:
    """Lag-1 correlation of leading zeros between consecutive nonces."""
    wire = template_wire() if wire is None else wire
    prev = 0
    n = 0
    s = s2 = 0.0
    sxy = 0.0
    for i in range(start, start + count):
        struct.pack_into("<I", wire, NONCE_OFFSET, i)
        lz = leading_zeros(double(bytes(wire)))
        if i:
            sxy += prev * lz
            n += 1
        s += lz
        s2 += lz * lz
        prev = lz
    mean = s / count
    var = s2 / count - mean * mean
    mean_pair = sxy / n
    # E[X_i X_{i+1}] - E[X]^2, normalised; both marginals have the same mean/var.
    cov = mean_pair - mean * mean
    r = cov / var if var else 0.0
    return {"count": count, "r_lag1": r, "stderr": 1.0 / math.sqrt(n), "mean_lz": mean}


# ---------------------------------------------------------------------------
# self-test: the scanner must find a lever when one exists
# ---------------------------------------------------------------------------

def planted_bit_lever(count: int = 1 << 13) -> dict:
    """A predictor planted on purpose: the top PoW bit copies inner byte 0, bit 0.

    `bit_conditional_scan` must light up on (byte 0, bit 0) with a huge |z|. If it
    does not, the scanner is blind and every negative result in this file is worthless.
    """

    def inner(w: bytes):
        return hashlib.sha256(w)

    def double(w: bytes) -> bytes:
        idigest = inner(w).digest()
        d = bytearray(hashlib.sha256(idigest).digest())
        d[31] = (d[31] & 0x7F) | ((idigest[0] & 1) << 7)  # bit 255 of the PoW value
        return bytes(d)

    return bit_conditional_scan(
        count, wire=bytearray(template_wire()), inner=inner, double=double
    )


def planted_lz_lever(count: int = 1 << 13) -> dict:
    """A predictor planted on purpose: the outer leading-zero count equals the inner's.

    `steering_lift` must report a multi-bit payoff for screening on the inner hash.
    """

    def inner(w: bytes):
        return hashlib.sha256(w)

    def double(w: bytes) -> bytes:
        idigest = inner(w).digest()
        inner_lz = min(leading_zeros(idigest), 255)
        v = int.from_bytes(hashlib.sha256(idigest).digest(), "little")
        v &= (1 << (256 - inner_lz)) - 1
        v |= 1 << (255 - inner_lz)
        return v.to_bytes(32, "little")

    return steering_lift(
        count, wire=bytearray(template_wire()), inner=inner, double=double
    )


def main() -> None:
    argv = sys.argv
    quick = "--quick" in argv
    if "--self-test" in argv:
        n = 1 << 10 if quick else 1 << 13
        scan = planted_bit_lever(n)
        lift = planted_lz_lever(n)
        print("instrument check — levers planted in a fake PoW, must be detected ->")
        print(
            f"  bit lever: max |z| {scan['max_abs_z']:.1f} at inner byte {scan['worst'][0]}, "
            f"bit {scan['worst'][1]}  (noise floor {scan['expected_max_abs_z_under_null']:.1f})"
        )
        print(
            f"  screening lever: top-1% lift {lift['lift']:+.3f} bits "
            f"(+- {lift['stderr']:.3f}) — must be clearly positive"
        )
        return

    n_hist = 1 << 14 if quick else 1 << 17
    n_lift = 1 << 16 if quick else 1 << 20
    n_bits = 1 << 13 if quick else 1 << 18
    n_seq = 1 << 15 if quick else 1 << 19

    print("\n=== CONTROL: uniformity of the mining predicate ===")
    u = uniformity_test(n_hist)
    print(f"candidates {u['count']:,}   chi2 {u['chi2']:.1f} (critical {u['critical']}) -> {u['verdict']}")
    print(f"mean leading zeros {u['mean_lz']:.4f} (expected {u['mean_lz_expected']:.4f}), "
          f"variance {u['var_lz']:.3f} (expected ~2)")

    print("\n=== LEVER 1: screen candidates on the inner hash ===")
    l = steering_lift(n_lift)
    print(f"candidates {l['count']:,}")
    print(f"mean leading zeros, all          {l['mean_lz_all']:.4f}")
    print(f"mean leading zeros, best 1%      {l['mean_lz_top1pct']:.4f}")
    print(f"lift = work saved                {l['lift']:+.4f} +- {l['stderr']:.4f} bits")

    print("\n=== LEVER 2: all 256 inner bits as predictors ===")
    s = bit_conditional_scan(n_bits)
    print(f"candidates {s['count']:,}   base rate {s['base_rate']:.4f}")
    print(f"max |z| {s['max_abs_z']:.2f} over {s['tests']} tests   "
          f"noise floor {s['expected_max_abs_z_under_null']:.2f}")
    print(f"worst predictor: inner byte {s['worst'][0]}, bit {s['worst'][1]}, p={s['worst'][2]:.5f}")

    print("\n=== LEVER 3: structure across consecutive nonces ===")
    q = sequence_autocorrelation(n_seq)
    print(f"lag-1 autocorrelation {q['r_lag1']:+.5f} +- {q['stderr']:.5f} "
          f"-> {'STRUCTURE' if abs(q['r_lag1']) > 5 * q['stderr'] else 'no structure'}")

    print("\n=== WHAT IT WOULD TAKE ===")
    saved = max(l["lift"], 0.0)
    print(f"measured steering: {saved:.4f} bits. A Bitcoin block at live difficulty costs")
    print("~2^79 trials; the best published shortcut on a 17-rounds-shorter function is")
    print("4.3 bits. Anything this scan could detect is reported above in the same units.")


if __name__ == "__main__":
    main()
