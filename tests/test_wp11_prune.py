"""WP11: work per winner. Tests for the filter-ceiling instrument.

The claim this module makes is a negative one, and a negative is only worth what the
instrument that produced it can see. So the tests come in two directions. Half of them
plant a leak and require the instrument to find it; the other half prove that on an
informative-less labelling the same instrument reports nothing, which is what makes the
SHA-256 null a measurement rather than an assertion.
"""

from __future__ import annotations

import math
import random
import struct
import unittest

from models.sha256 import IV, _pad, compress, sha256, state_to_bytes
from models.pow_harness import NONCE_OFFSET
from models import wp11_prune as w

SEED = w.SEED


def probe_blocks(count: int = 2048) -> list[bytes]:
    """Inner digests of a nonce sweep over one real fixture header."""
    base = w.templates(limit=1)[0]
    return w.outer_inputs(list(w.candidate_headers(base, count)))


class TestCostAccounting(unittest.TestCase):
    def test_units_per_candidate_comes_out_of_the_padding(self):
        """Three compressions naively, two with the inner first block shared."""
        acct = w.units_per_candidate()
        self.assertEqual(len(_pad(b"\x00" * 80)) // 64, acct["inner_blocks"])
        self.assertEqual(len(_pad(b"\x00" * 32)) // 64, acct["outer_blocks"])
        self.assertEqual((acct["inner_blocks"], acct["outer_blocks"]), (2, 1))
        self.assertEqual(acct["naive"], acct["inner_blocks"] + acct["outer_blocks"])
        self.assertEqual(acct["midstate"], 1 + acct["outer_blocks"])
        self.assertEqual(acct["shareable_blocks"], 1)

    def test_outer_block_is_exactly_what_sha256_pads_a_digest_to(self):
        """The filter is measured on this block, so it has to be the real path."""
        for i in range(4):
            x = sha256(bytes([i]) * 7)
            self.assertEqual(w.outer_block(x), _pad(x))
            self.assertEqual(state_to_bytes(compress(tuple(IV), w.outer_block(x))), sha256(x))

    def test_predicate_bit_agrees_with_a_direct_computation(self):
        rng = random.Random(SEED)
        for _ in range(50):
            d = bytes(rng.randrange(256) for _ in range(32))
            for depth in (1, 8, 79, 256):
                self.assertEqual(
                    w.predicate_bit(d, depth),
                    int.from_bytes(d, "little") < (1 << (256 - depth)),
                )
        with self.assertRaises(ValueError):
            w.predicate_bit(b"\x00" * 32, 0)

    def test_candidate_headers_vary_only_the_nonce(self):
        base = w.templates(limit=1)[0]
        heads = list(w.candidate_headers(base, 4, start_nonce=1000))
        self.assertEqual({h[:NONCE_OFFSET] for h in heads}, {heads[0][:NONCE_OFFSET]})
        nonces = [struct.unpack("<I", h[NONCE_OFFSET:])[0] for h in heads]
        self.assertEqual(nonces, [1000, 1001, 1002, 1003])
        self.assertEqual(heads[0][:NONCE_OFFSET], base.serialize()[:NONCE_OFFSET])


class TestCeiling(unittest.TestCase):
    """The ceiling is arithmetic, so it is checked against arithmetic."""

    def test_ceiling_is_the_log_of_the_unit_ratio(self):
        self.assertAlmostEqual(w.ceiling_bits(2.0, 1.0), 1.0)
        self.assertAlmostEqual(w.ceiling_bits(3.0, 1.0), math.log2(3.0))
        self.assertAlmostEqual(w.ceiling_bits(2.0, 1.0 + 1 / 64), math.log2(2 / 1.015625))
        self.assertEqual(w.ceiling_bits(2.0, 2.0), 0.0)

    def test_ceiling_falls_as_the_filter_decides_later(self):
        vals = [w.ceiling_bits(2.0, 1.0 + r / 64) for r in range(1, 64)]
        self.assertEqual(vals, sorted(vals, reverse=True))
        with self.assertRaises(ValueError):
            w.ceiling_bits(2.0, 3.0)
        with self.assertRaises(ValueError):
            w.ceiling_bits(2.0, 0.0)

    def test_an_uninformative_filter_cannot_beat_keeping_everything(self):
        """retain == keep is the null; its cost ratio is minimised at keep = 1.

        Derived, and worth stating because it is the line every reported number is
        measured against: a filter that carries no information can only add cost.
        """
        for ub, ua in ((1.0, 1.0), (2.0, 1.0), (1.0 + 8 / 64, 1 - 8 / 64)):
            keeps = [k / 64 for k in range(1, 65)]
            ratios = [w.work_ratio(units_before=ub, units_after=ua, keep=k, retain=k) for k in keeps]
            self.assertAlmostEqual(min(ratios), 1.0, places=12)
            self.assertEqual(ratios.index(min(ratios)), len(keeps) - 1)
            self.assertTrue(all(r >= 1.0 for r in ratios))
            self.assertAlmostEqual(
                w.bits_saved(units_before=ub, units_after=ua, keep=1.0, retain=1.0), 0.0, places=12
            )


class TestStatistics(unittest.TestCase):
    def test_auc_known_answers(self):
        self.assertEqual(w.auc([3, 1, 2], [1, 0, 0]), 1.0)   # the winner scores highest
        self.assertEqual(w.auc([1, 2, 3], [1, 0, 0]), 0.0)   # the winner scores lowest
        self.assertEqual(w.auc([5, 5, 5], [1, 0, 0]), 0.5)   # all tied
        self.assertAlmostEqual(w.auc([4, 3, 2, 1], [1, 1, 0, 0]), 1.0)
        self.assertTrue(math.isnan(w.auc([1, 2], [0, 0])))   # no winners to compare

    def test_null_auc_sd_matches_a_permutation_experiment(self):
        """The closed-form spread has to describe the actual sampling noise."""
        rng = random.Random(SEED)
        n, k = 400, 50
        scores = [rng.randrange(2**32) for _ in range(n)]
        est: list[float] = []
        for _ in range(400):
            labels = [1] * k + [0] * (n - k)
            rng.shuffle(labels)
            est.append(w.auc(scores, labels))
        measured = math.fsum(est) / len(est)
        sd = math.sqrt(sum((x - measured) ** 2 for x in est) / (len(est) - 1))
        predicted = w.null_auc_sd(k, n - k)
        self.assertAlmostEqual(measured, 0.5, delta=4 * predicted)
        self.assertLess(abs(sd - predicted) / predicted, 0.15,
                        f"instrument sd {predicted:.6f} vs measured {sd:.6f}")


class TestInstrumentSeesALeak(unittest.TestCase):
    """Without these the SHA-256 null means nothing."""

    blocks = probe_blocks()
    leak_round = 4

    def test_planted_leak_is_found_at_its_round(self):
        cps = (1, 2, self.leak_round, 8)
        wins, states = w.scored(
            self.blocks, depth=6, checkpoints=cps,
            digest_of=lambda b: w.leaky_digest(b, self.leak_round),
        )
        row = w.best_row(self.leak_round, wins, states, units_before_outer=1.0)
        self.assertGreater(row.max_auc_dev, 0.45,
                           "a planted leak worth |AUC-0.5| = 0.5 was not seen")
        self.assertGreater(
            row.bits, 0.8 * row.ceiling,
            f"detected the leak but banked {row.bits:.4f} of a {row.ceiling:.4f}-bit saving",
        )
        self.assertEqual(row.retain, 1.0, "a filter that drops winners is not a filter")

    def test_control_leaks_nothing_before_the_plant(self):
        """The leak is at round 4, and the instrument must not invent it earlier."""
        cps = (1, 2)
        wins, states = w.scored(
            self.blocks, depth=6, checkpoints=cps,
            digest_of=lambda b: w.leaky_digest(b, self.leak_round),
        )
        floor = max(r.bits for r in w.permutation_floor(wins, states, cps))
        for r in cps:
            row = w.best_row(r, wins, states, units_before_outer=1.0)
            self.assertLessEqual(row.bits, max(floor, 0.0) + 1e-12,
                                 f"round {r} reports a saving the shuffled labels do not")


class TestSha256ShowsNoLever(unittest.TestCase):
    """The result itself: measured against the ceiling and against the shuffled labels."""

    blocks = probe_blocks()
    cps = (1, 2, 4, 8)

    @classmethod
    def setUpClass(cls):
        cls.wins, cls.states = w.scored(cls.blocks, depth=6, checkpoints=cls.cps)
        cls.rows = [w.best_row(r, cls.wins, cls.states, units_before_outer=1.0, depth=6)
                    for r in cls.cps]
        cls.floor = w.permutation_floor(cls.wins, cls.states, cls.cps, units_before_outer=1.0)

    def test_no_checkpoint_beats_keeping_every_candidate(self):
        for row in self.rows:
            self.assertAlmostEqual(row.bits, 0.0, places=9,
                                   msg=f"round {row.rounds} claims a saving of {row.bits} bits")

    def test_no_checkpoint_beats_the_shuffled_labels(self):
        for row, null in zip(self.rows, self.floor):
            self.assertLessEqual(row.bits, max(null.bits, 0.0) + 1e-12,
                                 f"round {row.rounds}: {row.bits} vs shuffled {null.bits}")

    def test_predictor_strength_is_within_sampling_noise(self):
        for row in self.rows:
            # max over 8 words x 2 directions: a generous multiple of the exact sd.
            self.assertLess(row.max_auc_dev, 4.0 * row.null_auc_sd,
                            f"round {row.rounds}: |AUC-0.5| {row.max_auc_dev:.5f} at "
                            f"{row.null_auc_sd:.5f} sd")

    def test_every_row_reports_the_ceiling_it_is_beating(self):
        for row in self.rows:
            self.assertAlmostEqual(row.ceiling, w.ceiling_bits(2.0, 1.0 + row.rounds / 64))
            self.assertLess(row.bits, row.ceiling)

    def test_the_whole_filter_game_is_worth_under_one_bit(self):
        """The ceiling at round 1 is the most any filter can be worth, all of it banked."""
        self.assertLess(self.rows[0].ceiling, 1.0)
        self.assertLess(sum(r.bits for r in self.rows), 1e-9)

    def test_scan_is_deterministic(self):
        again = w.scan(self.blocks, depth=6, checkpoints=self.cps)
        self.assertEqual(
            [(r.rounds, r.bits, r.winners, round(r.max_auc_dev, 12)) for r in self.rows],
            [(r.rounds, r.bits, r.winners, round(r.max_auc_dev, 12)) for r in again],
        )


class TestRobustness(unittest.TestCase):
    def test_rejects_malformed_inputs(self):
        with self.assertRaises(ValueError):
            w.outer_block(b"\x00" * 31)
        with self.assertRaises(ValueError):
            w.leaky_digest(sha256(b"x"), 0)
        with self.assertRaises(ValueError):
            w.leaky_digest(sha256(b"x"), 65)
        self.assertEqual(
            w.work_ratio(units_before=1.0, units_after=1.0, keep=0.0, retain=1.0),
            float("inf"),
        )

    def test_templates_come_from_the_checked_in_fixtures(self):
        bases = w.templates(limit=3)
        self.assertEqual(len(bases), 3)
        for b in bases:
            self.assertEqual(len(b.serialize()), 80)
            self.assertEqual(len(b.prev_block), 64)


if __name__ == "__main__":
    unittest.main()
