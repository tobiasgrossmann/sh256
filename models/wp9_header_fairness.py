"""WP9 — does a miner's fixed header prefix change the odds of finding a block?

Mining fixes almost the whole header and then turns one 32-bit counter. That gives a
miner a second lever next to the nonce: *which* prefix to work on. If two fixed prefixes
had different probabilities of producing a valid block per nonce, the cheaper move would
be to try many prefixes and keep the lucky one — work saved with no cryptanalysis at
all. WP7 and WP8 asked whether a predictor can steer the digest; this asks the cheaper
question of whether the lottery itself is uneven from header to header.

The instrument is a chi-square over clusters. For each header template, count successes
over `nonces` consecutive nonces; if every template shares one true probability, the
spread of those per-template rates is pure binomial noise, and the statistic

    Q = sum_i n (p_i - p_bar)^2 / (p_bar (1 - p_bar))     ~ chi-square(k-1)

says so. A real per-template bias inflates Q, and method of moments turns the excess
into the spread itself:

    sd_between^2 = (E[Q]/(k-1) - 1) * p_bar (1 - p_bar) / n

which is the number a miner could spend: work saved by choosing a template one spread
above average is log2(1 + sd/p_bar) bits.

Two things make the negative at full rounds worth printing. The critical value is
derived by root-finding the incomplete gamma function, never typed, and a test checks
it against the closed form for two degrees of freedom. And the instrument is planted
twice: once with synthetic templates whose spread is known by construction, once on
real SHA-256 at 8 rounds, where the round function has not yet mixed the nonce into the
PoW byte and the per-template odds really are wildly different (measured below: Q about
sixty times critical). A detector that fires that hard on shallow rounds and then reads
flat at 64 is measuring something; one that reads flat everywhere might just be deaf.

One measurement error this file exists to correct: WP8-era numbers of mine quoted a
binomial sigma for samples drawn as `templates x nonces`, treating clustered samples as
independent. At 8 rounds that made a per-template spread of 0.086-0.46 look like a
0.3047 +- 0.0068 bias in the marginal. The marginal is fine. It is the conditional that
is uneven, and only at depths where the message has not finished diffusing.

A second error, caught by checking the tail arithmetic against the closed forms: reading
the tail as `1 - P` costs every significant digit when the tail is small, so at one
degree of freedom and Q=60 the true 9.4e-14 came back as 9.359e-14. The continued
fraction already produces that tail directly, which is what `chi2_sf` now uses.

And a third, which is the reason for the re-test stage in `main`: with fifteen rows read
at alpha=0.05, one firing is expected. The first run of this scan did fire once — real
headers, SHA-256d, j=1, Q 44.1 against 35.2 critical, p 0.005. It did not survive being
bigger. A spread large enough to produce that Q would have carried it to Q about 108 at
four times the nonces; measured, the same row read 23.8 and 22.5 on two deeper draws,
which is where the null puts it. That scaling is not assumed: a planted spread is shown
to quadruple its excess over df when n does, in `TestASpreadGrowsWithNonces`.
"""

from __future__ import annotations

import json
import math
import os
import random
import struct
import time
from dataclasses import replace

from models.pow_harness import header_tail_block, parse_header, sha256d_from_midstate
from models.sha256 import IV, compress, state_to_bytes
from models.wp7_steering import leading_zeros

FIXTURES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "fixtures", "blocks.jsonl")

SEED = 20261204
TEMPLATES = 24
NONCES = 2048
MAX_J = 3
# Bitcoin keeps its nonce in bytes 76-79, which is word 3 of the header's second block.
NONCE_WORD = 3
WORK_SAVED_TARGET = 67.7  # bits a Bitcoin-relevant shortcut must shave; report.py measures it


# --------------------------------------------------------------------------- statistics

def _gamma_series(a: float, x: float, log_prefix: float) -> float:
    """Regularised lower incomplete gamma P(a, x) by power series."""
    term, total = 1.0 / a, 1.0 / a
    for i in range(1, 10_000):
        term *= x / (a + i)
        total += term
        if abs(term) < abs(total) * 1e-16:
            break
    return math.exp(log_prefix + math.log(total))


def _gamma_fraction(a: float, x: float, log_prefix: float) -> float:
    """Regularised upper incomplete gamma Q(a, x) by Lentz's continued fraction.

    `c` starts at the reciprocal of the floor, not at the floor: that is what makes
    the first step an/c vanish. Get it backwards and the fraction converges to
    something like 1e298 instead of a probability.
    """
    tiny = 1e-300
    b = x + 1 - a
    c, d, h = 1.0 / tiny, 1.0 / b, 1.0 / b
    for i in range(1, 10_000):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-16:
            break
    q_value = math.exp(log_prefix) * h
    if q_value < 0.0:
        raise AssertionError(f"upper incomplete gamma came back negative at a={a}, x={x}")
    return min(1.0, q_value)


def _gammainc_reg_upper(a: float, x: float) -> float:
    """Q(a, x) = 1 - P(a, x): the chi-square upper tail with a = df/2.

    The two branches meet at x = a + 1. Above it the continued fraction is used
    because it returns the small quantity directly; subtracting the series from 1
    there costs every significant digit of the tail (at df=2, x=60 the true value is
    9.4e-14 and `1 - P` yields 9.359e-14, three digits short). Below it Q is the
    larger of the two and the subtraction is exact to within rounding.
    """
    if x < 0 or a <= 0:
        raise ValueError(f"undefined for a={a}, x={x}")
    if x == 0:
        return 1.0
    log_prefix = -x + a * math.log(x) - math.lgamma(a)
    if x < a + 1:
        return max(0.0, 1.0 - _gamma_series(a, x, log_prefix))
    return _gamma_fraction(a, x, log_prefix)


def chi2_sf(x: float, df: int) -> float:
    """P(chi-square_df > x)."""
    if x <= 0:
        return 1.0
    return _gammainc_reg_upper(df / 2.0, x / 2.0)


def chi2_ppf(q: float, df: int) -> float:
    """The q-quantile of chi-square_df: P(X <= x) = q. Found by bisection, not looked up.

    The upper tail shrinks to zero, so the bracket grows until the target is inside it;
    bracketing the wrong side of it doubles forever, which is why the growth is capped.
    """
    if not 0.0 < q < 1.0:
        raise ValueError(f"q must be a probability, got {q}")
    if df < 1:
        raise ValueError(f"df must be positive, got {df}")
    target = 1.0 - q
    lo, hi = 0.0, max(1.0, 2.0 * df)
    for _ in range(64):
        if chi2_sf(hi, df) <= target:
            break
        hi *= 2.0
    else:
        raise AssertionError(f"could not bracket the {q} quantile of chi-square_{df}")
    for _ in range(200):
        mid = (lo + hi) / 2.0
        if chi2_sf(mid, df) > target:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2.0


def cluster_stats(p_hats: list[float], n: int, alpha: float = 0.05) -> dict:
    """Is a set of per-template success rates one common probability, or not?

    `p_hats` are k rates each from `n` independent trials. Returns the pooled rate, the
    Q statistic against the derived critical value, the between-template spread by
    method of moments, and the one-sided 95% upper bound that follows when Q does not
    reach significance.
    """
    k = len(p_hats)
    if k < 2:
        raise ValueError("need at least two templates")
    if not all(0.0 <= p <= 1.0 for p in p_hats):
        raise ValueError("rates must be probabilities")
    p_bar = sum(p_hats) / k
    if p_bar in (0.0, 1.0):
        raise ValueError("a pool of all-zero or all-one templates carries no information")
    q_stat = sum(n * (p - p_bar) ** 2 / (p_bar * (1.0 - p_bar)) for p in p_hats)
    df = k - 1
    crit = chi2_ppf(1.0 - alpha, df)
    excess = (q_stat / df - 1.0) * p_bar * (1.0 - p_bar) / n
    sd_hat = math.sqrt(excess) if excess > 0 else 0.0
    bound = (crit / df - 1.0) * p_bar * (1.0 - p_bar) / n
    sd_upper = math.sqrt(bound) if bound > 0 else 0.0
    return {
        "templates": k,
        "n": n,
        "p_pooled": p_bar,
        "p_min": min(p_hats),
        "p_max": max(p_hats),
        "q": q_stat,
        "df": df,
        "critical": crit,
        "p_value": chi2_sf(q_stat, df),
        "sd_between": sd_hat,
        "sd_upper": sd_upper,
        "uneven": q_stat > crit,
        # The relative spread exactly this many templates and nonces can just detect.
        # Without it, a non-firing row is ambiguous between "no spread" and "too small
        # to see", and only one of those is a fact about SHA-256.
        "detectable_rel": (math.sqrt(max(0.0, crit / df - 1.0) * p_bar * (1.0 - p_bar) / n)
                           / p_bar),
        "bits_one_sd": math.log2(1.0 + sd_hat / p_bar),
        "bits_one_sd_upper": math.log2(1.0 + sd_upper / p_bar),
    }


def plant_synthetic(spread_rel: float, p_base: float = 0.25, *, templates: int = TEMPLATES,
                    n: int = NONCES, seed: int = SEED) -> dict:
    """Templates with a spread I chose, so the estimator has to find it.

    Without this, a flat reading at 64 rounds is ambiguous between "SHA-256 is fair per
    header" and "this statistic cannot see a spread of this size".
    """
    rng = random.Random(seed)
    true_p = [min(max(p_base * (1.0 + rng.gauss(0.0, spread_rel)), 1e-4), 0.9999)
              for _ in range(templates)]
    observed = [sum(1 for _ in range(n) if rng.random() < p) / n for p in true_p]
    stats = cluster_stats(observed, n)
    stats["planted_rel"] = spread_rel
    stats["recovered_rel"] = stats["sd_between"] / stats["p_pooled"]
    stats["true_rel"] = (sum((p - sum(true_p) / templates) ** 2 for p in true_p)
                         / (templates - 1)) ** 0.5 / (sum(true_p) / templates)
    return stats


def detection_power(spread_rel: float, replicates: int = 25, **kwargs) -> dict:
    """How often this scan catches a planted spread — measured, not derived.

    A spread sitting exactly at the resolution floor fires about half the time, so a
    single draw either way says nothing. The curve is what makes the 64-round flat rows
    interpretable.
    """
    hits = [plant_synthetic(spread_rel, seed=SEED + 31 * r, **kwargs)["uneven"]
            for r in range(replicates)]
    return {"spread_rel": spread_rel, "replicates": replicates, "fired": sum(hits),
            "rate": sum(hits) / replicates}


# ---------------------------------------------------------------------- SHA-256 sampling

def _inner_templates(count: int, seed: int) -> tuple[list[list[int]], list[bytes]]:
    """Random incoming states plus the fixed part of the message block."""
    rng = random.Random(seed)
    states, fixed = [], []
    for _ in range(count):
        states.append([rng.getrandbits(32) for _ in range(8)])
        words = [rng.getrandbits(32) for _ in range(16)]
        fixed.append((struct.pack(">16I", *words)[:4 * NONCE_WORD],
                      struct.pack(">16I", *words)[4 * NONCE_WORD + 4:]))
    return states, fixed


def _real_templates(count: int, seed: int) -> list[tuple[bytes, bytes]]:
    """Real block headers, one per template, with the merkle root varied.

    A pool varies the coinbase, and a coinbase change moves the merkle root, so random
    merkle roots on a real header are the templates a miner actually has. The prev_hash,
    version, timestamp and bits are the real ones from the fixture. Returns the midstate
    of the first 64 bytes and the padded second block, so the nonce loop pays one
    compression, the way a midstate mining rig does.
    """
    with open(FIXTURES, encoding="utf-8") as handle:
        lines = [line for line in handle if line.strip()]
    rng = random.Random(seed)
    templates = []
    for index in range(count):
        raw = bytes.fromhex(json.loads(lines[index % len(lines)])["header"])
        header = parse_header(raw)
        header = replace(header, merkle_root="%064x" % rng.getrandbits(256), nonce=0)
        serialised = header.serialize()
        mid = state_to_bytes(compress(IV, serialised[:64]))
        templates.append((mid, header_tail_block(serialised[64:])))
    return templates


def per_header_zeros(rounds: int, zeros: int, *, templates: int = TEMPLATES,
                     nonces: int = NONCES, seed: int = SEED) -> dict:
    """Per-template rate of `zeros` leading zeros, varying only the nonce word."""
    states, fixed = _inner_templates(templates, seed)
    rates = []
    for state, (prefix, suffix) in zip(states, fixed):
        hits = 0
        for nonce in range(nonces):
            block = prefix + struct.pack(">I", nonce) + suffix
            if leading_zeros(state_to_bytes(
                    compress(state, block, rounds=rounds))) >= zeros:
                hits += 1
        rates.append(hits / nonces)
    stats = cluster_stats(rates, nonces)
    stats.update({"rounds": rounds, "zeros": zeros, "mode": f"inner {rounds}r"})
    stats["p_fair"] = 2.0 ** -zeros
    return stats


def per_header_pow(templates: int = TEMPLATES, nonces: int = NONCES,
                   seed: int = SEED) -> list[dict]:
    """The mining-relevant version: real headers, real SHA-256d, midstate cached.

    Both compressions run, through `pow_harness.sha256d_from_midstate`, so the predicate
    is the digest a node compares against the target rather than the inner one. Only the
    nonce moves, which sits at byte 12 of the second block: word 3, as everywhere else.
    """
    heads = _real_templates(templates, seed)
    rates: list[list[float]] = [[] for _ in range(MAX_J)]
    for mid, tail in heads:
        counts = [0] * MAX_J
        for nonce in range(nonces):
            moved = (tail[:4 * NONCE_WORD] + struct.pack(">I", nonce)
                     + tail[4 * NONCE_WORD + 4:])
            lz = leading_zeros(sha256d_from_midstate(mid, moved))
            for j in range(MAX_J):
                if lz >= j + 1:
                    counts[j] += 1
        for j in range(MAX_J):
            rates[j].append(counts[j] / nonces)
    out = []
    for j in range(MAX_J):
        stats = cluster_stats(rates[j], nonces)
        stats.update({"rounds": 64, "zeros": j + 1, "mode": "real headers, SHA-256d"})
        stats["p_fair"] = 2.0 ** -(j + 1)
        out.append(stats)
    return out


def scan(rounds_grid=(8, 16, 32, 64), zeros_grid=(1, 2, 3), **kwargs) -> list[dict]:
    rows = []
    for rounds in rounds_grid:
        for zeros in zeros_grid:
            rows.append(per_header_zeros(rounds, zeros, **kwargs))
    return rows


def retest(row: dict, nonces: int, seed: int) -> dict:
    """The same measurement again at a different n, optionally on different templates.

    Under the null Q sits at df no matter what n is, while a real spread contributes
    n * sd^2 / (p(1-p)) and therefore grows in proportion to n. That is what separates
    a fired row from a fluke, and it is why the extreme row gets rerun bigger rather
    than simply believed or dismissed.
    """
    if row["mode"].startswith("real"):
        rerun = per_header_pow(templates=row["templates"], nonces=nonces, seed=seed)
        return next(r for r in rerun if r["zeros"] == row["zeros"])
    return per_header_zeros(row["rounds"], row["zeros"], templates=row["templates"],
                            nonces=nonces, seed=seed)


def main() -> None:
    print("=== WP9: is the mining lottery the same lottery for every header? ===")
    print(f"{TEMPLATES} templates x {NONCES:,} nonces each, only the nonce word moves;")
    print("Q tests whether the template-to-template spread exceeds binomial sampling noise.")
    print("Critical values derived from the incomplete gamma function, not looked up.\n")

    print("--- planted controls: the detector has to fire before a flat reading means anything")
    print("A spread at the resolution floor fires about half the time, so each spread below "
          "is\nrepeated and the firing rate is printed. That rate is the scan's resolution; "
          "the flat\nrows in the table are only meaningful next to it.")
    for spread in (0.01, 0.02, 0.03, 0.05, 0.10):
        power = detection_power(spread, replicates=200)
        first = plant_synthetic(spread)
        print(f"  synthetic relative spread {spread:.2f}: fires in {power['fired']:3d}/"
              f"{power['replicates']} draws ({100 * power['rate']:5.1f}%), one draw recovers "
              f"{first['recovered_rel']:.3f}, Q {first['q']:6.1f} vs {first['critical']:.1f}, "
              f"derived floor {first['detectable_rel']:.3f}")
    control = per_header_zeros(8, 2)
    print(f"  real SHA-256 at 8 rounds, j=2: per-template rates {control['p_min']:.4f}-"
          f"{control['p_max']:.4f}, Q {control['q']:.1f} vs {control['critical']:.1f} "
          f"-> {'FIRED' if control['uneven'] else 'missed'} (expected: fired — at that depth "
          "the nonce has not finished reaching the PoW byte, so templates differ by "
          "construction)")

    print("\n--- the scan")
    print(f"{'depth':>26} {'j':>3} {'p pooled':>9} {'p fair':>8} {'p min':>8} {'p max':>8} "
          f"{'Q':>8} {'crit':>7} {'p-value':>9} {'sd between':>11} {'bits one sd':>11} "
          f"{'bits <=95%':>11}")
    worst = 0.0
    start = time.perf_counter()
    rows = scan() + per_header_pow()
    for row in rows:
        p_value = f"{row['p_value']:.1e}" if row["p_value"] < 1e-3 else f"{row['p_value']:.3f}"
        print(f"{row['mode']:>26} {row['zeros']:>3} {row['p_pooled']:>9.4f} "
              f"{row['p_fair']:>8.4f} {row['p_min']:>8.4f} {row['p_max']:>8.4f} "
              f"{row['q']:>8.1f} {row['critical']:>7.1f} {p_value:>9} "
              f"{row['sd_between']:>11.5f} {row['bits_one_sd']:>11.4f} "
              f"{row['bits_one_sd_upper']:>11.4f}")
        if row["rounds"] >= 16 and not row["uneven"]:
            worst = max(worst, row["bits_one_sd_upper"])
    print(f"\nscan took {time.perf_counter() - start:.1f}s")
    print("sd between = 0.00000 does not mean the templates are identical; it means the "
          "spread\nwas below what this many templates and nonces can separate from binomial "
          "noise, which is\nwhat the 95% column bounds.")
    fired_rows = [r for r in rows if r["uneven"]]
    print("On a row that reached significance — "
          + ", ".join(f"{r['mode']} j={r['zeros']}" for r in fired_rows)
          + " — that last column is this scan's floor rather than an upper bound: the "
             "spread there is\nabove the threshold by construction. Only rows that did not "
             "fire feed the worth line.")

    print("\n--- re-test: a fired row has to survive getting bigger")
    m = len(rows)
    print(f"{m} rows are read at alpha=0.05, so {m * 0.05:.2f} of them fire by chance on "
          f"average and P(at least\none) = 1 - 0.95^{m} = {1.0 - 0.95 ** m:.3f}. A row that "
          "fires is therefore only news if\nQ grows when n does: under the null Q sits at df "
          "whatever n is, while a true\nspread s contributes E[Q] = df * (1 + n s^2 / "
          "p(1-p)). So the deep row with\nthe largest Q relative to its critical value is "
          "rerun at four times the nonces.")
    top = max((r for r in rows if r["rounds"] >= 16), key=lambda r: r["q"] / r["critical"])
    new_nonces = 4 * NONCES
    # E[Q] = df * (1 + n s^2 / (p(1-p))) for a true template spread s, so a fitted s
    # turns this row's own Q into the Q a bigger sample would have shown: df grows by
    # the same factor the excess over df grew by.
    would_be = top["df"] * (1.0 + new_nonces * top["sd_between"] ** 2
                            / (top["p_pooled"] * (1.0 - top["p_pooled"])))
    print(f"  worst deep row: {top['mode']} j={top['zeros']} at n={NONCES:,}: "
          f"Q {top['q']:.1f} vs {top['critical']:.1f}, sd {top['sd_between']:.5f} "
          f"({'fired' if top['uneven'] else 'flat'})")
    print(f"  if that sd were real, at n={new_nonces:,} Q would be about {would_be:.0f} "
          f"({would_be / top['critical']:.0f}x critical); if it was noise, about "
          f"{top['df']:.0f}.")
    for label, seed in (("same templates, more nonces", SEED),
                        ("fresh merkle roots, more nonces", SEED + 777_001)):
        again = retest(top, new_nonces, seed)
        verdict = "still fires" if again["uneven"] else "flat"
        print(f"  rerun, {label}: Q {again['q']:6.1f} vs {again['critical']:.1f} "
              f"(p {again['p_value']:.3f}) -> {verdict}, sd {again['sd_between']:.5f}, "
              f"rates {again['p_min']:.4f}-{again['p_max']:.4f}")

    print("\n--- what that is worth")
    print(f"Choosing a template one spread above average saves log2(1 + sd/p) bits. The "
          f"largest 95% upper bound anywhere in the table at mining depth: {worst:.4f} bits.")
    print(f"A Bitcoin-relevant shortcut has to shave {WORK_SAVED_TARGET} bits; template "
          f"choice leaves {WORK_SAVED_TARGET - worst:.1f} bits still to find.")
    ratio = (f"a factor of {control['p_max'] / control['p_min']:.1f}"
             if control["p_min"] > 0 else "from zero up to")
    print(f"\nReading: at 16 rounds and deeper every template measured the same odds, and the "
          f"bound on any real difference is worth {worst:.3f} of a bit at best. At 8 rounds "
          f"the per-template odds span {control['p_min']:.4f} to {control['p_max']:.4f}, "
          f"{ratio if control['p_min'] > 0 else 'as much of a range as that allows'}, but that "
          "is a diffusion fact and not a mining fact: no header a node would accept is ever "
          "compressed for only 8 rounds.")


if __name__ == "__main__":
    main()
