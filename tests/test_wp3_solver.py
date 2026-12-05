"""Are the WP3 instruments reading the right thing?

`wp3_solver.py` prints verdicts and ratios a reader will take as statements about
SHA-256 mining. Before those numbers are quoted, three things have to be checked:

- the depth-dependency map (`pow_word_dependency`) agrees with the shift-register
  structure it is supposed to follow — a word reaching the PoW byte too early would make
  a mining row mean something it does not;
- the guess baseline is what it claims to be: a nonce-only search whose winning nonces
  sit at the fair density 2^zeros. The *mean* cost is not the thing to check against
  2^zeros — below the mixing depth the wins are not independent draws, and `lottery_shape`
  measures that layout against a null this file validates on a synthetic lottery;
- the three verdicts stay three separate answers: SAT (and verified), UNSAT, and
  out of budget. Collapsing the last two is how a slow laptop gets reported as a proof;
- the row formatter puts those three words on the page, so the report cannot say
  "solver did not finish" where it means "no block exists".
"""

from __future__ import annotations

import random
import statistics
import struct
import unittest

from models.sha256 import compress, state_to_bytes
from models.wp3_solver import (
    FIRST_NONCE_ROUNDS,
    NONCE_WORD,
    SEED,
    _period,
    _row,
    brute_force_zeros,
    lottery_shape,
    memoryless_shape,
    pow_word_dependency,
    search_zeros,
    verify_encoder,
)
from models.wp7_steering import leading_zeros


class TestWordDependency(unittest.TestCase):
    """Message word w reaches the PoW byte from round w+4, and not before."""

    def test_reach_set_follows_the_four_round_delay(self):
        for rounds in (4, 5, 8, 12, 16):
            expected = [w for w in range(16) if w + 4 <= rounds]
            self.assertEqual(pow_word_dependency(rounds), expected,
                             f"rounds={rounds}: reach set does not match the register delay")

    def test_all_words_reach_once_the_schedule_is_in(self):
        # Past round 16 every W_i is a function of the whole block.
        self.assertEqual(pow_word_dependency(32), list(range(16)))

    def test_the_nonce_is_inert_below_round_7(self):
        """The statement the mining grid rests on: no nonce can move the PoW condition
        before round 7, because the nonce sits in word 3 and the delay is four rounds."""
        self.assertEqual(FIRST_NONCE_ROUNDS, NONCE_WORD + 4)
        for rounds in (4, 5, 6):
            self.assertNotIn(NONCE_WORD, pow_word_dependency(rounds),
                             f"rounds={rounds}: the nonce moved the PoW byte after all")
        self.assertIn(NONCE_WORD, pow_word_dependency(FIRST_NONCE_ROUNDS))


class TestGuessBaseline(unittest.TestCase):
    """The lottery baseline the ratios divide by, measured rather than assumed."""

    def test_wins_sit_at_the_fair_density_at_every_depth_that_has_them(self):
        """The density claim behind every ratio: 2^zeros of the nonces win, at 8 and at 16
        rounds alike. Only the *arrangement* of those wins changes with depth."""
        for rounds in (8, 16):
            s = lottery_shape(rounds, 4, states=6, window=4096)
            self.assertAlmostEqual(s["density"], 2.0 ** -4, delta=0.02,
                                   msg=f"rounds={rounds}: {s['density']:.5f} wins per nonce")

    def test_at_mining_depth_mean_and_median_both_land_near_the_geometric_expectation(self):
        """Where the report quotes a guess cost, the mean is the fair 2^j and the median
        agrees with it. Bounds are loose (3x either side) to catch a broken loop, not a fit."""
        for rounds in (12, 16):
            for zeros in (3, 4):
                g = brute_force_zeros(rounds, zeros, trials=32)
                self.assertFalse(g["inert"])
                self.assertEqual(g["trials"], 32)
                self.assertEqual(g["capped"], 0, f"rounds={rounds} zeros={zeros}")
                for label in ("mean", "median"):
                    self.assertGreater(g[label], 2 ** zeros / 4,
                                       f"rounds={rounds} zeros={zeros}: {label} {g[label]}")
                    self.assertLess(g[label], 3 * 2 ** zeros,
                                    f"rounds={rounds} zeros={zeros}: {label} {g[label]}")

    def test_below_the_mixing_depth_the_mean_is_not_the_typical_cost(self):
        """At 8 rounds this search takes 505 nonces on average and 50 by median at j=3
        (723 and 92 at j=4), against a fair 2^j of 8 and 16: the wins arrive in clusters, so
        a mean divides the ratios for the wrong header. The report prints median next to mean,
        and `lottery_shape` measures the clustering that makes the two disagree."""
        for zeros in (3, 4):
            g = brute_force_zeros(8, zeros, trials=64)
            self.assertFalse(g["inert"])
            self.assertEqual(g["capped"], 0)
            self.assertLess(g["median"], 12 * 2**zeros,
                            f"zeros={zeros}: median {g['median']} is not a plausible wait")
            self.assertGreater(g["mean"], 4 * 2**zeros,
                               f"zeros={zeros}: mean {g['mean']} shows no clustering")
            self.assertGreater(g["mean"], g["median"], "a skewed lottery without a tail")

    def test_a_capped_trial_is_reported_not_silently_averaged(self):
        g = brute_force_zeros(8, 20, cap=8)
        self.assertEqual(g["trials"], 1)
        self.assertEqual(g["capped"], 1, "a search that never hit was counted as a normal trial")

    def test_the_nonce_only_baseline_reports_inert_depths(self):
        g = brute_force_zeros(4, 8)
        self.assertTrue(g["inert"])
        self.assertIsNone(g["mean"])
        self.assertEqual(g["attempts"], [])

    def test_the_returned_attempt_count_reproduces_a_real_hit(self):
        """Read the winning nonce back and re-check it: a loop that breaks without a hit
        would still return a plausible mean, and every ratio in the report divides by it."""
        zeros = 3
        g = brute_force_zeros(8, zeros)
        self.assertTrue(g["attempts"])
        rng = random.Random(SEED)
        state = [rng.getrandbits(32) for _ in range(8)]
        base = struct.pack(">16I", *(rng.getrandbits(32) for _ in range(16)))
        nonce = g["attempts"][0] - 1
        block = base[:4 * NONCE_WORD] + struct.pack(">I", nonce) + base[4 * NONCE_WORD + 4:]
        self.assertGreaterEqual(
            leading_zeros(state_to_bytes(compress(state, block, rounds=8))), zeros,
            f"trial 0 stopped at nonce {nonce}, which does not meet the condition",
        )


class TestMemorylessNull(unittest.TestCase):
    """The fair-lottery expectation the layout ratios divide by, checked on a real lottery."""

    def test_the_null_matches_a_synthetic_fair_lottery(self):
        """Before the report prints "6.7x the fair longest run" about SHA-256, the fair
        number itself has to be right. Simulated draws, not theory: 200 windows of 4,096
        nonces at p = 1/8, medians against the prediction."""
        window, p, rng = 4096, 0.125, random.Random(20261204)
        gaps, firsts = [], []
        for _ in range(200):
            longest = run = first = 0
            for n in range(window):
                hit = rng.random() < p
                if not first and hit:
                    first = n + 1
                run = 0 if hit else run + 1
                longest = max(longest, run)
            gaps.append(longest)
            firsts.append(first)
        null = memoryless_shape(window, p)
        self.assertLess(abs(statistics.median(gaps) - null["gap_expected"]) / null["gap_expected"],
                        0.25, f"fair longest run predicted {null['gap_expected']:.1f}, "
                              f"measured {statistics.median(gaps)}")
        self.assertLess(abs(statistics.median(firsts) - null["first_expected"]) / null["first_expected"],
                        0.25, f"fair first win predicted {null['first_expected']:.1f}, "
                              f"measured {statistics.median(firsts)}")

    def test_the_null_refuses_a_rate_that_is_not_a_probability(self):
        for p in (0.0, 1.0, -0.1, 1.5):
            with self.assertRaises(ValueError):
                memoryless_shape(4096, p)


class TestLotteryLayout(unittest.TestCase):
    """What the guess looks like at the depths the report prints, and the period finder."""

    def test_the_first_round_the_nonce_reaches_the_byte_is_an_exact_lattice(self):
        """Round 7 is not a lottery at all: which nonces win repeats with a fixed period,
        and every sampled header holds exactly the fair 2^-6 of them — the arrangement is
        what degenerates, not the count."""
        s = lottery_shape(FIRST_NONCE_ROUNDS, 6, states=4, window=1024)
        self.assertEqual(s["period"], 256, f"period {s['period']}")
        self.assertAlmostEqual(s["density"], 2.0 ** -6, places=10)
        self.assertAlmostEqual(s["density_min"], 2.0 ** -6, places=10)
        self.assertAlmostEqual(s["density_max"], 2.0 ** -6, places=10)

    def test_one_round_later_the_period_is_gone_but_the_clumping_is_not(self):
        s = lottery_shape(8, 4, states=6, window=4096)
        self.assertIsNone(s["period"], "round 8 still repeats a fixed win pattern")
        self.assertGreater(s["gap_set"], 1, "every winning nonce is the same distance apart")
        self.assertGreater(s["gap_ratio"], 3.0,
                           f"longest losing run {s['gap_ratio']:.1f}x fair is not clustering")
        self.assertLess(s["adjacent"], 0.05,
                        f"adjacent wins {s['adjacent']:.3f} — wins touch again at round 8")

    def test_at_mining_depth_the_layout_is_where_an_independent_draw_puts_it(self):
        s = lottery_shape(16, 4, states=6, window=4096)
        self.assertIsNone(s["period"])
        self.assertGreater(s["gap_ratio"], 0.4,
                           f"longest losing run {s['gap_ratio']:.1f}x fair: too short to be a lottery")
        self.assertLess(s["gap_ratio"], 2.5,
                        f"longest losing run {s['gap_ratio']:.1f}x fair: still clustered at 16 rounds")

    def test_the_period_finder_reads_a_planted_pattern_and_refuses_a_meaningless_one(self):
        # Two planted lattices and one unstructured vector, so a period printed for SHA-256
        # means the pattern repeats across the whole window rather than once.
        self.assertEqual(_period([n % 7 == 0 for n in range(300)], 64), 7)
        self.assertEqual(_period([n % 4 < 2 for n in range(300)], 64), 4)
        # The same lattice with one displaced win: no shift matches, which is the point —
        # a printed period has to hold across the entire window, not merely repeat once.
        lattice = [n % 7 == 0 for n in range(300)]
        lattice[14], lattice[15] = False, True
        self.assertIsNone(_period(lattice, 64))
        self.assertIsNone(_period([True] * 256, 64), "an all-win window has no meaningful period")
        self.assertIsNone(_period([False] * 256, 64))
        rng = random.Random(20261204)
        self.assertIsNone(_period([rng.random() < 0.1 for _ in range(256)], 64))


class TestVerdictsStayDistinct(unittest.TestCase):
    """SAT, UNSAT and out of budget must never be printed as one outcome."""

    def test_no_block_at_rounds_1_to_3_satisfies_a_leading_zero(self):
        for rounds in (1, 2, 3):
            r = search_zeros(rounds, 1, max_seconds=5.0)
            self.assertEqual(r["verdict"], "UNSAT", f"rounds={rounds}")
            self.assertFalse(r["solved"])
            self.assertIsNone(r["verified"], "nothing was found, so nothing could be verified")

    def test_the_solver_is_sat_where_no_nonce_can_reach(self):
        """Round 4 is below FIRST_NONCE_ROUNDS: guessing cannot produce a leading zero
        there at all, while the solver — handed all 512 message bits — does. Not a mining
        result; a check that the model's freedom is what the report says it is."""
        r = search_zeros(4, 6, max_seconds=30.0)
        self.assertEqual(r["verdict"], "SAT")
        self.assertTrue(r["verified"])
        self.assertGreaterEqual(r["leading_zeros"], 6)
        self.assertEqual(r["open_message_bits"], 0,
                         "a message bit was left open, so the printed block is not the model's")

    def test_a_deep_instance_reports_a_budget_and_not_a_proof(self):
        r = search_zeros(32, 8, max_seconds=0.5)
        self.assertEqual(r["verdict"], "out of budget")
        self.assertIsNone(r["verified"])
        self.assertFalse(r["solved"])

    def test_encoder_verification_is_true_at_every_round_count_checked(self):
        for rounds in (4, 6):
            v = verify_encoder(rounds)
            self.assertTrue(v["solved"] and v["verified"], f"rounds={rounds}")


class TestRowFormatting(unittest.TestCase):
    def test_row_labels_a_giveup_as_a_giveup(self):
        per_comp = {8: 1e-4}
        row = _row({"rounds": 8, "zeros": 8, "verdict": "out of budget", "conflicts": 12,
                    "seconds": 20.0, "clauses": 47241}, per_comp)
        self.assertIn("out of budget", row)
        self.assertNotIn("equivalents", row)

    def test_row_reports_verified_zeros_for_a_win(self):
        row = _row({"rounds": 8, "zeros": 8, "verdict": "SAT", "conflicts": 0,
                    "decisions": 5, "seconds": 1.0, "clauses": 47241, "build_seconds": 0.02,
                    "leading_zeros": 9, "verified": True}, {8: 0.5})
        self.assertIn("verified=True", row)
        self.assertIn("2 equivalents", row)

    def test_a_digest_meeting_the_condition_survives_the_read_back(self):
        """Independent of the solver: compress a block directly and confirm the leading
        zeros are counted where a node counts them."""
        state = [0x01020304] * 8
        block = struct.pack(">16I", *range(16))
        digest = state_to_bytes(compress(state, block, rounds=8))
        self.assertEqual(leading_zeros(digest), 256 - int.from_bytes(digest, "little").bit_length())


if __name__ == "__main__":
    unittest.main()
