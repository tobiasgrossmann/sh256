"""WP8's guarantees.

Every "no joint predictor exists" sentence in `wp8_joint.py` rests on two things being
true at once: the instruments compute what they claim, and they fire on levers of the
shape they are built to find. Both are tested here, on real SHA-256 and on planted
functions, before any negative number is quoted.
"""

from __future__ import annotations

import hashlib
import math
import random
import unittest

from models.wp7_steering import pow_value
from models.wp8_joint import (
    STATE_BITS,
    additive_screen,
    mask_lanes,
    parity,
    parity_scan,
    planted_parity_lever,
    planted_weighted_lever,
    random_masks,
    PLANTED_WEIGHT_BITS,
)


def naive_parity(value: int, mask: int) -> int:
    return bin(value & mask).count("1") & 1


class TestParityArithmetic(unittest.TestCase):
    def test_matches_a_bit_count_over_random_masks(self):
        rng = random.Random(20261203)
        for _ in range(120):
            value = rng.getrandbits(STATE_BITS)
            for weight in (1, 2, 3, 4, 9, 33):
                mask = sum(1 << b for b in rng.sample(range(STATE_BITS), weight))
                self.assertEqual(parity(value, mask), naive_parity(value, mask))

    def test_bit_indices_are_pow_significance(self):
        # Bit 255 is the most significant bit of the little-endian PoW value, i.e. bit 7
        # of the last wire byte. Read the digest the other way round and every number in
        # wp8 becomes meaningless without changing any of them.
        top_set = b"\x00" * 31 + b"\x80"
        top_clear = b"\x00" * 31 + b"\x7F"
        self.assertEqual(parity(pow_value(top_set), 1 << 255), 1)
        self.assertEqual(parity(pow_value(top_clear), 1 << 255), 0)

    def test_lanes_rebuild_the_mask_with_no_overlap(self):
        rng = random.Random(11)
        for _ in range(200):
            weight = rng.randint(1, 12)
            mask = sum(1 << b for b in rng.sample(range(STATE_BITS), weight))
            lanes = mask_lanes(mask)
            self.assertEqual(sum(byte << shift for shift, byte in lanes), mask)
            self.assertLessEqual(len(lanes), weight)
            self.assertEqual(len({shift for shift, _ in lanes}), len(lanes))
            self.assertTrue(all(byte for _, byte in lanes))


class TestSampler(unittest.TestCase):
    def test_masks_have_the_requested_shape_and_are_reproducible(self):
        a = random_masks(4, 40, random.Random(7))
        b = random_masks(4, 40, random.Random(7))
        c = random_masks(4, 40, random.Random(8))
        self.assertEqual(len(a), 40)
        self.assertEqual(len(set(a)), 40)
        self.assertTrue(all(bin(m).count("1") == 4 for m in a))
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_scan_size_is_the_number_of_tests_it_reports(self):
        s = parity_scan(1 << 8, per_weight=6, weights=(2, 3, 4))
        self.assertEqual(s["tests"], 18)
        self.assertEqual(s["count"], 1 << 8)
        self.assertIn(s["worst"]["weight"], (2, 3, 4))


class TestDetectorsFire(unittest.TestCase):
    def test_parity_scan_finds_a_planted_characteristic_condition(self):
        scan = planted_parity_lever(1 << 12)
        self.assertEqual(scan["worst"]["weight"], 2)
        self.assertEqual(
            scan["worst"]["bits"], scan["planted"],
            "the planted parity must win against the sampled distractor pairs",
        )
        self.assertGreater(scan["max_abs_z"], 3 * scan["noise_floor"])
        self.assertAlmostEqual(scan["base_rate"], 0.5, delta=0.05)

    def test_additive_screen_finds_a_planted_graded_lever(self):
        a = planted_weighted_lever()
        self.assertGreater(a["lift"], 0.2)
        self.assertGreater(a["lift"], 5 * a["stderr"])

    def test_the_fit_puts_the_signal_on_the_planted_bits(self):
        a = planted_weighted_lever(count=1 << 13)
        largest = sorted(
            range(STATE_BITS), key=lambda b: -abs(a["weights"][b])
        )[: len(PLANTED_WEIGHT_BITS)]
        self.assertEqual(sorted(largest), sorted(PLANTED_WEIGHT_BITS))


class TestNullIsCalibrated(unittest.TestCase):
    """The noise floor must match what an explicitly random function produces."""

    def test_an_independent_fake_pow_sits_at_the_predicted_floor(self):
        def independent(w: bytes) -> bytes:
            return hashlib.sha256(w + b"|null-hypothesis").digest()

        fake = parity_scan(1 << 13, per_weight=48, double=independent)
        real = parity_scan(1 << 13, per_weight=48)
        self.assertLess(fake["max_abs_z"], fake["noise_floor"] + 2.0)
        self.assertLess(real["max_abs_z"], fake["noise_floor"] + 2.0)


class TestRealSha256(unittest.TestCase):
    def test_no_low_weight_parity_predicts_the_top_bit(self):
        s = parity_scan(1 << 13, per_weight=48)
        self.assertLess(s["max_abs_z"], s["noise_floor"] + 1.5)

    def test_the_strongest_additive_screen_saves_nothing_out_of_sample(self):
        a = additive_screen(1 << 14, holdout=1 << 15)
        self.assertLess(abs(a["lift"]), 5 * a["stderr"])
        self.assertLess(a["kept"], a["holdout_count"])

    def test_fitted_weights_are_noise_sized(self):
        a = additive_screen(1 << 13, holdout=1 << 13)
        per_bit_stderr = math.sqrt(0.25 / (a["train_count"] / 2))
        self.assertLess(a["max_abs_weight"], 6 * per_bit_stderr)

    def test_a_distant_nonce_range_agrees(self):
        a = additive_screen(1 << 13, holdout=1 << 14, start=1 << 30)
        self.assertLess(abs(a["lift"]), 5 * a["stderr"])
        self.assertAlmostEqual(a["base_rate"], 0.5, delta=0.02)


if __name__ == "__main__":
    unittest.main()
