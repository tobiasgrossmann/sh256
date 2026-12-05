"""Tests for WP7, and the reason its negative results are trustworthy.

Every "there is no lever" claim in wp7_steering.py is backed by a test that plants a
lever and requires the scanner to find it. A detector that never fires is
indistinguishable from a detector that cannot fire, so both directions are tested.
"""

from __future__ import annotations

import struct
import unittest

from models.pow_harness import NONCE_OFFSET
from models.wp7_steering import (
    bit_conditional_scan,
    leading_zero_histogram,
    leading_zeros,
    planted_bit_lever,
    planted_lz_lever,
    pow_value,
    sequence_autocorrelation,
    steering_lift,
    template_wire,
    uniformity_test,
    sha256d,
)


def digest_with_leading_zeros(k: int) -> bytes:
    """A digest whose PoW value has exactly k leading zero bits."""
    v = 1 << (255 - k)
    return v.to_bytes(32, "little")


class TestPoWValueConvention(unittest.TestCase):
    """Get this wrong and every leading-zero number in the programme is nonsense."""

    def test_little_endian_read(self) -> None:
        self.assertEqual(pow_value(b"\x01" + b"\x00" * 31), 1)
        self.assertEqual(pow_value(b"\x00" * 31 + b"\x01"), 1 << 248)

    def test_leading_zeros_counts_the_comparison_value(self) -> None:
        self.assertEqual(leading_zeros(b"\xff" * 32), 0)
        self.assertEqual(leading_zeros(b"\x00" * 32), 256)
        self.assertEqual(leading_zeros(digest_with_leading_zeros(0)), 0)
        self.assertEqual(leading_zeros(digest_with_leading_zeros(1)), 1)
        self.assertEqual(leading_zeros(digest_with_leading_zeros(79)), 79)
        # Little-endian read: the *last* byte holds the most significant bits, so
        # 0x0f there means the top four bits of the value are set -> only 4 leading
        # zeros. Reading it the other way round is the classic off-by-convention bug.
        self.assertEqual(leading_zeros(b"\x00" * 31 + b"\x0f"), 4)
        self.assertEqual(leading_zeros(b"\xf0" + b"\x00" * 31), 248)

    def test_matches_the_harness_predicate(self) -> None:
        """`meets_target` compares the same integer this module counts zeros of."""
        from models.pow_harness import GENESIS_BITS, BlockHeader

        h = BlockHeader(1, "00" * 32, "11" * 32, 0, GENESIS_BITS, 0)
        v = pow_value(sha256d(h.serialize()))
        self.assertEqual(v < h.target(), h.meets_target())


class TestControlUniformity(unittest.TestCase):
    def test_histogram_counts_every_candidate(self) -> None:
        h = leading_zero_histogram(4096)
        self.assertEqual(sum(h["bins"].values()), 4096)
        self.assertEqual(h["count"], 4096)

    def test_mining_predicate_is_uniform(self) -> None:
        u = uniformity_test(1 << 14)
        self.assertEqual(u["verdict"], "uniform", f"chi2={u['chi2']}")
        self.assertAlmostEqual(u["mean_lz"], 1.0, delta=0.05)
        self.assertAlmostEqual(u["var_lz"], 2.0, delta=0.3)

    def test_a_non_uniform_function_is_rejected(self) -> None:
        """The control must be able to fail, or it is decoration."""

        def always_two(_wire: bytes) -> bytes:
            return digest_with_leading_zeros(2)

        u = uniformity_test(2048, double=always_two)
        self.assertEqual(u["verdict"], "NOT UNIFORM — investigate")


class TestDetectorsFire(unittest.TestCase):
    """Planted levers. If these fail, the real results below mean nothing."""

    def test_bit_scanner_finds_a_copied_bit(self) -> None:
        scan = planted_bit_lever(1 << 13)
        self.assertEqual(scan["worst"][0], 0, "should point at inner byte 0")
        self.assertEqual(scan["worst"][1], 0, "should point at bit 0")
        self.assertGreater(
            scan["max_abs_z"], 3 * scan["expected_max_abs_z_under_null"],
            "planted 1-bit lever not detected",
        )

    def test_screening_rule_finds_a_forced_lz_relation(self) -> None:
        lift = planted_lz_lever(1 << 13)
        self.assertGreater(lift["lift"], 2.0, "planted screening lever not paid off")
        self.assertGreater(lift["lift"], 5 * lift["stderr"])

    def test_autocorrelation_finds_parity_structure(self) -> None:
        wire = template_wire()

        def parity_double(w: bytes) -> bytes:
            (n,) = struct.unpack_from("<I", w, NONCE_OFFSET)
            d = sha256d(w)
            return digest_with_leading_zeros(0) if n % 2 == 0 else d

        q = sequence_autocorrelation(1 << 14, wire=bytearray(wire), double=parity_double)
        self.assertLess(q["r_lag1"], -0.1, "parity structure in consecutive nonces missed")


class TestRealSha256(unittest.TestCase):
    """The actual measurements. Deterministic: fixed nonce ranges, fixed template."""

    # |z| that pure noise can produce across 256 tests is around 3.3; 4.0 leaves margin
    # and still fires on anything a real attacker could monetise.
    NOISE_CEILING = 4.0

    def test_no_inner_bit_predicts_the_top_pow_bit(self) -> None:
        s = bit_conditional_scan(1 << 15)
        self.assertLess(
            s["max_abs_z"], self.NOISE_CEILING,
            f"a lever appeared at {s['worst']}: re-check before believing anything",
        )

    def test_screening_on_the_inner_hash_saves_nothing_measurable(self) -> None:
        l = steering_lift(1 << 17)
        self.assertLess(abs(l["lift"]), 5 * l["stderr"], f"lift {l['lift']:+.4f}")

    def test_consecutive_nonces_are_uncorrelated(self) -> None:
        q = sequence_autocorrelation(1 << 17)
        self.assertLess(abs(q["r_lag1"]), 5 * q["stderr"])

    def test_two_independent_nonce_ranges_agree(self) -> None:
        """Same conclusion from a different slice of the space — not a lucky window."""
        low = steering_lift(1 << 15, start=0)
        high = steering_lift(1 << 15, start=1 << 30)
        for r in (low, high):
            self.assertLess(abs(r["lift"]), 5 * r["stderr"])
        scan_high = bit_conditional_scan(1 << 14, start=1 << 30)
        self.assertLess(scan_high["max_abs_z"], self.NOISE_CEILING)


if __name__ == "__main__":
    unittest.main()
