"""WP9's guarantees.

WP9 answers "does the header I fix change my odds?" with a chi-square over clusters, and
every number in that answer is computed here rather than looked up: the critical value by
root-finding the incomplete gamma function, the spread by method of moments, the work
saved by a logarithm. So three things have to be true before "template choice is worth
under 0.06 bits" is worth saying.

  1. the distribution arithmetic agrees where a closed form exists — even degrees of
     freedom have an exact finite sum, one of them agrees with `math.erfc`;
  2. the scan fires on spreads of a size I chose, and does not fire when I plant none,
     at the rate the nominal alpha promises;
  3. the plumbing that turns a block header into a cached midstate plus a nonce hole
     hashes the same bytes a node would hash.

The confirmation that a fired row does not survive four times the nonces takes about
fifteen seconds and runs only on request:

    SEC_SLOW=1 python3 -m unittest discover -s tests -t .
"""

from __future__ import annotations

import json
import math
import os
import random
import unittest
from dataclasses import replace

from models.pow_harness import parse_header, sha256d_from_midstate
from models.sha256 import sha256d
from models.wp9_header_fairness import (
    FIXTURES,
    NONCE_WORD,
    SEED,
    _gammainc_reg_upper,
    _inner_templates,
    _real_templates,
    chi2_ppf,
    chi2_sf,
    cluster_stats,
    detection_power,
    per_header_pow,
    per_header_zeros,
    plant_synthetic,
    retest,
)
from models.wp7_steering import leading_zeros

SLOW = os.environ.get("SEC_SLOW") == "1"


def even_df_tail(x: float, df: int) -> float:
    """The exact chi-square upper tail for even df: exp(-x/2) * sum_{k<m} (x/2)^k / k!.

    An integer shape parameter makes the incomplete gamma an elementary function, which
    is what lets a derived implementation be checked against something that is not a
    table. Odd degrees of freedom have no such form and get sampled instead.
    """
    if df % 2:
        raise ValueError("closed form only for even df")
    half = x / 2.0
    return math.exp(-half) * sum(half ** k / math.factorial(k) for k in range(df // 2))


class TestDerivedDistribution(unittest.TestCase):
    def test_df_1_agrees_with_erfc(self):
        for x in (0.05, 0.5, 1.0, 3.841458820694124, 9.0, 20.0, 40.0):
            exact = math.erfc(math.sqrt(x / 2.0))
            self.assertAlmostEqual(chi2_sf(x, 1), exact, places=12,
                                   msg=f"df=1 at x={x}")

    def test_even_degrees_agree_with_the_closed_form(self):
        for df in (2, 4, 6, 8, 12, 24):
            for x in (0.05, 0.3, 1.0, 5.0, float(df), df * 1.5, df * 2.5, 100.0):
                exact = even_df_tail(x, df)
                self.assertAlmostEqual(chi2_sf(x, df), exact, delta=exact * 1e-11 + 1e-300,
                                       msg=f"df={df} at x={x}")

    def test_deep_tail_keeps_its_significant_digits(self):
        # Reading the tail as 1 - P leaves 9.359e-14 where the true value is
        # 9.3576e-14: three of the fourteen digits gone to cancellation. This is the
        # regression guard, because the p-values this file prints live in that tail.
        for df, x in ((2, 60.0), (2, 200.0), (4, 100.0), (6, 300.0)):
            exact = even_df_tail(x, df)
            self.assertLess(abs(chi2_sf(x, df) - exact) / exact, 1e-12,
                            msg=f"tail lost digits at df={df}, x={x}")

    def test_the_quantile_inverts_the_tail(self):
        for df in (1, 5, 23, 40):
            for q in (0.01, 0.5, 0.95, 0.999):
                x = chi2_ppf(q, df)
                self.assertAlmostEqual(chi2_sf(x, df), 1.0 - q, delta=1e-9,
                                       msg=f"df={df}, q={q}")

    def test_df_2_quantile_is_the_closed_form(self):
        # P(X > x) = exp(-x/2) = 0.05 inverts to x = -2 ln 0.05 with no table involved.
        self.assertAlmostEqual(chi2_ppf(0.95, 2), -2.0 * math.log(0.05), places=9)

    def test_odd_degree_agrees_with_sampling(self):
        rng = random.Random(7)
        draws = sorted(sum(rng.gauss(0.0, 1.0) ** 2 for _ in range(23)) for _ in range(40_000))
        empirical = draws[int(0.95 * len(draws))]
        derived = chi2_ppf(0.95, 23)
        # The 95% point of chi-square_23 has density ~0.02, so 2000 draws in that tail
        # put the empirical quantile within ~0.1 of it; 0.5 is a deliberately wide net
        # that still would not hide an error in the branch switch.
        self.assertLess(abs(empirical - derived), 0.5,
                        f"sampled {empirical:.3f} against derived {derived:.3f}")
        self.assertLess(abs(sum(draws) / len(draws) - 23.0), 0.4)

    def test_rejects_inputs_it_cannot_answer(self):
        for q in (0.0, 1.0, -0.1, 1.5):
            with self.assertRaises(ValueError):
                chi2_ppf(q, 23)
        with self.assertRaises(ValueError):
            chi2_ppf(0.95, 0)
        with self.assertRaises(ValueError):
            _gammainc_reg_upper(0.0, 1.0)
        with self.assertRaises(ValueError):
            _gammainc_reg_upper(1.0, -1.0)


class TestClusterStats(unittest.TestCase):
    RATES = [0.24, 0.31, 0.19, 0.27, 0.22, 0.28, 0.26, 0.21]
    N = 1024

    def setUp(self):
        self.stats = cluster_stats(self.RATES, self.N)

    def test_q_is_the_cluster_sum_and_not_a_pooled_variance(self):
        p_bar = sum(self.RATES) / len(self.RATES)
        expected = sum(self.N * (r - p_bar) ** 2 / (p_bar * (1.0 - p_bar)) for r in self.RATES)
        self.assertAlmostEqual(self.stats["q"], expected, places=9)
        self.assertEqual(self.stats["df"], len(self.RATES) - 1)
        self.assertAlmostEqual(self.stats["p_value"], chi2_sf(expected, len(self.RATES) - 1))

    def test_a_fair_coin_does_not_fire(self):
        stats = cluster_stats([0.25] * 12, 2048)
        self.assertEqual(stats["q"], 0.0)
        self.assertFalse(stats["uneven"])
        self.assertEqual(stats["sd_between"], 0.0)
        self.assertEqual(stats["bits_one_sd"], 0.0)

    def test_work_saved_is_the_log_of_the_rate_ratio(self):
        for stats in (self.stats, plant_synthetic(0.15)):
            for sd_key, bits_key in (("sd_between", "bits_one_sd"),
                                     ("sd_upper", "bits_one_sd_upper")):
                expected = math.log2(1.0 + stats[sd_key] / stats["p_pooled"])
                self.assertAlmostEqual(stats[bits_key], expected, places=12)

    def test_upper_bound_comes_from_the_derived_critical_value(self):
        df, p_bar, n = self.stats["df"], self.stats["p_pooled"], self.N
        crit = chi2_ppf(0.95, df)
        expected = math.sqrt((crit / df - 1.0) * p_bar * (1.0 - p_bar) / n)
        self.assertAlmostEqual(self.stats["sd_upper"], expected, places=12)
        self.assertAlmostEqual(self.stats["critical"], crit, places=9)

    def test_the_bound_is_only_a_bound_when_nothing_is_detected(self):
        # sd_upper is the spread that would put Q exactly at the critical value. That
        # makes it this scan's resolution floor always, and an upper bound on the real
        # spread only in the case where the test does not reject: past the threshold the
        # point estimate exceeds it by construction, so printing it as "at most" there
        # would report a number SHA-256 already contradicts.
        for spread in (0.0, 0.01):
            stats = plant_synthetic(spread)
            self.assertFalse(stats["uneven"], f"a null-level spread {spread} fired")
            self.assertLessEqual(stats["sd_between"], stats["sd_upper"])
        fired = plant_synthetic(0.20)
        self.assertTrue(fired["uneven"])
        self.assertGreater(fired["sd_between"], fired["sd_upper"])

    def test_rejects_samples_that_carry_no_information(self):
        with self.assertRaises(ValueError):
            cluster_stats([0.5], 100)
        with self.assertRaises(ValueError):
            cluster_stats([0.5, 1.2], 100)
        with self.assertRaises(ValueError):
            cluster_stats([0.0, 0.0], 100)
        with self.assertRaises(ValueError):
            cluster_stats([1.0, 1.0], 100)


class TestPlantedLevers(unittest.TestCase):
    def test_a_chosen_spread_is_found_and_measured(self):
        # The estimator has to recover the spread I put in, not merely notice that some
        # spread exists; otherwise the bits column describes an unknown quantity.
        for spread in (0.05, 0.10, 0.20):
            stats = plant_synthetic(spread)
            self.assertTrue(stats["uneven"], f"missed a {spread} spread: Q {stats['q']:.1f}")
            self.assertLess(abs(stats["recovered_rel"] - stats["true_rel"]),
                            0.25 * stats["true_rel"],
                            f"planted {spread}, recovered {stats['recovered_rel']:.3f} "
                            f"against a true {stats['true_rel']:.3f}")

    def test_nothing_is_planted_and_nothing_is_found_at_the_nominal_rate(self):
        power = detection_power(0.0, replicates=80)
        self.assertLessEqual(power["rate"], 0.15,
                             f"a null spread fired {power['fired']}/80; alpha is not 0.05")

    def test_firing_rate_rises_with_the_spread(self):
        rates = [detection_power(s, replicates=40)["rate"] for s in (0.0, 0.02, 0.05, 0.10)]
        self.assertEqual(rates, sorted(rates), f"non-monotone power curve: {rates}")
        self.assertGreaterEqual(rates[-1], 0.95, f"a 0.10 spread fired only {rates[-1]:.0%}")


class TestFairnessOnSha256(unittest.TestCase):
    def test_the_marginal_odds_are_the_fair_coin(self):
        for rounds, zeros in ((16, 1), (64, 1), (64, 2)):
            row = per_header_zeros(rounds, zeros, templates=12, nonces=512)
            self.assertAlmostEqual(row["p_pooled"], 2.0 ** -zeros, delta=0.04,
                                   msg=f"{rounds} rounds j={zeros}")

    def test_shallow_rounds_are_uneven_between_templates(self):
        # Positive control: at 8 rounds the nonce has not finished reaching the PoW byte,
        # so per-template odds genuinely differ. An instrument that misses this is deaf.
        row = per_header_zeros(8, 2, templates=12, nonces=512)
        self.assertGreater(row["q"], 2.0 * row["critical"],
                           f"8-round control only reached Q {row['q']:.1f} "
                           f"against {row['critical']:.1f}")
        self.assertTrue(row["uneven"])

    def test_deep_rounds_leave_little_room_for_a_choice(self):
        for rounds in (16, 32, 64):
            for zeros in (1, 2):
                row = per_header_zeros(rounds, zeros, templates=12, nonces=512)
                self.assertLess(row["bits_one_sd_upper"], 0.25,
                                f"{rounds} rounds j={zeros} allowed {row['bits_one_sd_upper']:.3f}"
                                " bits of advantage")

    def test_real_headers_leave_little_room_for_a_choice(self):
        for row in per_header_pow(templates=8, nonces=1024):
            self.assertLess(row["bits_one_sd_upper"], 0.25,
                            f"j={row['zeros']} allowed {row['bits_one_sd_upper']:.3f} bits")

    def test_only_the_nonce_word_moves(self):
        _, fixed = _inner_templates(3, SEED)
        for prefix, suffix in fixed:
            self.assertEqual(len(prefix), 4 * NONCE_WORD)
            self.assertEqual(len(prefix) + 4 + len(suffix), 64)


@unittest.skipUnless(SLOW, "set SEC_SLOW=1 to run the confirmation re-test")
class TestAFiredRowDoesNotSurviveBeingBigger(unittest.TestCase):
    """The one row of the scan that fired nominally was real headers, SHA-256d, j=1.

    Measured: Q 44.1 against 35.2 critical at 2048 nonces, p 0.005, which among fifteen
    rows is close to what chance produces. A genuine per-template spread of that fitted
    size contributes E[Q] = df (1 + n s^2 / (p(1-p))), so quadrupling n would carry it to
    about 108. Under the null Q stays at df = 23 whatever n is. That is the difference
    this checks, and it is why the scan's headline bound comes from the deeper sample.
    """

    def test_the_nominal_firing_does_not_scale_with_nonces(self):
        first = next(r for r in per_header_pow(templates=24, nonces=2048, seed=SEED)
                     if r["zeros"] == 1)
        again = retest(first, 8192, SEED)
        self.assertLess(again["q"], again["critical"],
                        f"Q {first['q']:.1f} at n=2048 became {again['q']:.1f} at n=8192 "
                        f"against {again['critical']:.1f} critical: treat it as real, not noise")
        self.assertLess(again["bits_one_sd_upper"], 0.05,
                        f"the deeper sample still allows {again['bits_one_sd_upper']:.3f} bits")


class TestHeaderPlumbing(unittest.TestCase):
    def test_cached_midstate_path_hashes_the_same_bytes(self):
        # WP9's throughput comes from compressing only the header's second block per
        # nonce. If the midstate or the nonce hole were wrong, every number in the scan
        # would describe a hash the network never sees.
        with open(FIXTURES, encoding="utf-8") as handle:
            lines = [line for line in handle if line.strip()]
        rng = random.Random(SEED)
        for index, (mid, tail) in enumerate(_real_templates(3, SEED)):
            root = "%064x" % rng.getrandbits(256)
            header = replace(parse_header(bytes.fromhex(json.loads(lines[index])["header"])),
                             merkle_root=root, nonce=0)
            self.assertEqual(sha256d_from_midstate(mid, tail), sha256d(header.serialize()),
                             f"fixture {index}")

    def test_the_nonce_hole_sits_where_consensus_puts_the_nonce(self):
        rng = random.Random(SEED)
        with open(FIXTURES, encoding="utf-8") as handle:
            lines = [line for line in handle if line.strip()]
        for index in range(2):
            root = "%064x" % rng.getrandbits(256)
            serialised = replace(parse_header(bytes.fromhex(json.loads(lines[index])["header"])),
                                 merkle_root=root, nonce=0).serialize()
            _, tail = _real_templates(2, SEED)[index]
            self.assertEqual(tail[4 * NONCE_WORD:4 * NONCE_WORD + 4],
                             serialised[76:80], "the nonce word is not header bytes 76-79")
            self.assertEqual(tail[16:], b"\x80" + b"\x00" * 39 + (80 * 8).to_bytes(8, "big"),
                             "the second block is not the padding an 80-byte header gets")

    def test_leading_zeros_are_counted_from_the_pow_end(self):
        # The PoW value is the digest read little-endian, so the bytes that buy a miner
        # work are the last ones in the digest, not the first. Counting from the wrong
        # end moves the predicate to a different byte and no rate in the scan means
        # anything afterwards.
        self.assertEqual(leading_zeros(b"\x00" * 32), 256)
        self.assertEqual(leading_zeros(b"\xff" * 32), 0)
        self.assertEqual(leading_zeros(b"\x00" * 31 + b"\x80"), 0)
        self.assertEqual(leading_zeros(b"\x00" * 31 + b"\x01"), 7)
        self.assertEqual(leading_zeros(b"\xff" + b"\x00" * 31), 248)


class TestASpreadGrowsWithNonces(unittest.TestCase):
    """The re-test argument, checked where the truth can be planted.

    Dismissing a fired row as noise is only legitimate if a real spread would have grown
    with the sample. With replicates of a planted spread, mean Q follows the law the
    scan's estimator is built on, E[Q] = df (1 + n s^2 / (p(1-p))): with nothing planted
    Q sits at df whatever n is, and with a spread planted the excess over df grows in
    proportion to n. Both halves are needed; a scan that could not tell them apart would
    have no business reading the deep rows flat.
    """

    @staticmethod
    def _mean_q(spread_rel: float, n: int, replicates: int = 300) -> float:
        qs = [plant_synthetic(spread_rel, templates=12, n=n, seed=SEED + 31 * r)["q"]
              for r in range(replicates)]
        return sum(qs) / len(qs)

    def test_mean_q_tracks_the_derived_law(self):
        for spread_rel, n in ((0.0, 256), (0.0, 1024), (0.05, 256), (0.05, 1024)):
            observed = self._mean_q(spread_rel, n)
            predicted = 11 * (1.0 + n * (0.25 * spread_rel) ** 2 / (0.25 * 0.75))
            self.assertLess(abs(observed - predicted), 1.5,
                            f"spread {spread_rel}, n={n}: mean Q {observed:.2f} against "
                            f"the predicted {predicted:.2f}")

    def test_no_spread_leaves_q_at_df_however_big_the_sample(self):
        for n in (256, 1024):
            self.assertLess(abs(self._mean_q(0.0, n) - 11.0), 1.5,
                            f"Q drifted with n={n}, so a flat row would not mean flat odds")

    def test_a_planted_spread_amplifies_the_excess_fourfold(self):
        # 256 -> 1024 nonces: the excess over df has to quadruple, which is the property
        # the real headers' j=1 row failed when it was rerun deeper.
        small = self._mean_q(0.05, 256) - 11.0
        large = self._mean_q(0.05, 1024) - 11.0
        self.assertGreater(large / small, 2.5,
                           f"excess went {small:.2f} -> {large:.2f} over a 4x sample")


if __name__ == "__main__":
    unittest.main()
