import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import pow_harness as pow_h
from models.pow_harness import (
    BlockHeader,
    difficulty,
    find_nonce,
    hashes_from_difficulty,
    nbits_to_target,
    scan_extra_nonce,
    search_space_size,
    seconds_to_block,
    simulate,
    target_to_nbits,
)

REGTEST_BITS = 0x207FFFFF  # difficulty ~1, grindable in-process
MAINNET_GENESIS_BITS = 0x1D00FFFF
# Target for 0x1d00ffff, restated from the compact-encoding formula rather than
# typed as a hex literal: the literal typed here was 59 digits instead of 64.
GENESIS_TARGET_HEX = f"{0x00FFFF << (8 * (0x1D - 3)):064x}"
# Wire offsets, so an off-by-one in serialize() fails loudly.
OFF_VERSION, OFF_PREV, OFF_MERKLE, OFF_TIME, OFF_BITS, OFF_NONCE = (0, 4, 36, 68, 72, 76)


def easy_header(bits: int = REGTEST_BITS) -> BlockHeader:
    return BlockHeader(
        version=1,
        prev_block="00" * 32,
        merkle_root="11" * 32,
        timestamp=1_231_006_505,
        bits=bits,
        nonce=0,
    )


class TestNBits(unittest.TestCase):
    def test_genesis_target(self):
        value = nbits_to_target(MAINNET_GENESIS_BITS)
        self.assertEqual(f"{value:064x}", GENESIS_TARGET_HEX)
        # Independent of the formula above: the published genesis target has 224
        # significant bits and this display shape.
        self.assertEqual(value.bit_length(), 224)
        self.assertTrue(f"{value:064x}".startswith("00000000ffff"))

    def test_small_exponent_shifts_right(self):
        self.assertEqual(nbits_to_target(0x0200FFFF), 0x00FFFF >> 8)

    def test_exponent_three_is_mantissa(self):
        self.assertEqual(nbits_to_target(0x03123456), 0x123456)

    def test_negative_flag_rejected(self):
        with self.assertRaises(ValueError):
            nbits_to_target(0x1D8000FF)

    def test_out_of_range_rejected(self):
        for bad in (-1, 1 << 32):
            with self.assertRaises(ValueError):
                nbits_to_target(bad)

    def test_round_trip_canonical_form(self):
        for bits in (0x1D00FFFF, 0x1A05A586, 0x207FFFFF, 0x1E0FFFFF, 0x03123456):
            with self.subTest(bits=hex(bits)):
                self.assertEqual(target_to_nbits(nbits_to_target(bits)), bits)

    def test_round_trip_realistic_mainnet_target(self):
        bits = 0x1D00FFFF
        self.assertEqual(target_to_nbits(nbits_to_target(bits)), bits)

    def test_encoding_is_monotonic(self):
        a, b = nbits_to_target(0x1D00FFFF), nbits_to_target(0x1C00FFFF)
        self.assertGreater(a, b)
        self.assertGreater(difficulty(b), difficulty(a))


class TestDifficultyMath(unittest.TestCase):
    def test_genesis_difficulty_is_one(self):
        self.assertEqual(difficulty(nbits_to_target(0x1D00FFFF)), 1.0)

    def test_expected_trials_scale(self):
        self.assertEqual(hashes_from_difficulty(2.0), 2 * 2**32)

    def test_seconds_to_block(self):
        self.assertAlmostEqual(seconds_to_block(1.0, 2**32), 1.0)

    def test_regtest_difficulty_is_fractional(self):
        self.assertLess(difficulty(nbits_to_target(REGTEST_BITS)), 1.0)


class TestHeader(unittest.TestCase):
    def test_serialized_length(self):
        self.assertEqual(len(easy_header().serialize()), 80)

    def test_display_hex_is_reversed_on_wire(self):
        h = BlockHeader(1, "ab" + "00" * 31, "11" * 32, 0, REGTEST_BITS, 0)
        wire = h.serialize()
        # Display hex "ab000...0" reverses to "...000ab": 0xab lands at the end of the field.
        self.assertEqual(wire[OFF_PREV + 31], 0xAB)
        self.assertEqual(wire[OFF_PREV], 0x00)
        self.assertEqual(wire[OFF_MERKLE], 0x11)

    def test_little_endian_fields(self):
        h = BlockHeader(1, "00" * 32, "11" * 32, 0x12345678, REGTEST_BITS, 0xDEADBEEF)
        wire = h.serialize()
        self.assertEqual(wire[OFF_VERSION:OFF_VERSION + 4], b"\x01\x00\x00\x00")
        self.assertEqual(wire[OFF_TIME:OFF_TIME + 4], b"\x78\x56\x34\x12")
        self.assertEqual(wire[OFF_BITS:OFF_BITS + 4], bytes.fromhex("ffff7f20"))
        self.assertEqual(wire[OFF_NONCE:OFF_NONCE + 4], b"\xef\xbe\xad\xde")
        self.assertEqual(len(wire), 80)

    def test_rejects_malformed_hex(self):
        for bad in ("ab" * 31, "zz" * 32):
            with self.assertRaises(ValueError):
                BlockHeader(1, bad, "11" * 32, 0, 0x207FFFFF, 0).serialize()

    def test_hash_is_sha256d_reversed(self):
        import hashlib

        wire = easy_header().serialize()
        expected = hashlib.sha256(hashlib.sha256(wire).digest()).digest()[::-1].hex()
        self.assertEqual(easy_header().block_hash(), expected)


class TestMining(unittest.TestCase):
    def test_finds_nonce_at_regtest_difficulty(self):
        found = find_nonce(easy_header(), limit=5_000_000)
        self.assertIsNotNone(found)
        candidate = BlockHeader(**{**easy_header().__dict__, "nonce": found})
        self.assertTrue(candidate.meets_target())
        self.assertLess(candidate.hash_int(), candidate.target())

    def test_nonce_search_is_deterministic(self):
        self.assertEqual(
            find_nonce(easy_header(), limit=200_000),
            find_nonce(easy_header(), limit=200_000),
        )

    def test_space_sizing_reports_shortfall(self):
        result = simulate(2**60, hash_rate_hps=2**40)
        self.assertFalse(result["nonce_field_sufficient"])
        self.assertEqual(result["required_extra_nonce_bits"], 60 + 32 - 32)

    def test_space_sizing_sufficient_case(self):
        self.assertTrue(search_space_size(nonce_bits=32) >= hashes_from_difficulty(1.0))

    def test_extra_nonce_expands_space(self):
        calls = []

        def merkle(extra: int) -> str:
            calls.append(extra)
            return f"{extra:064x}"

        # Mainnet-scale target: no hit is plausible in 3 attempts, so every attempt
        # must be observed. At regtest difficulty the scan succeeds early and the
        # call count is not a property of the code.
        scan_extra_nonce(easy_header(bits=MAINNET_GENESIS_BITS), merkle, attempts=3)
        self.assertEqual(len(calls), 3)


class TestSimulate(unittest.TestCase):
    def test_output_shape(self):
        r = simulate(2**46, hash_rate_hps=10**18)
        for key in ("difficulty", "expected_trials", "expected_seconds", "required_extra_nonce_bits"):
            self.assertIn(key, r)

    def test_time_estimate(self):
        # 2^46 difficulty at 1 EH/s: 2^46 * 2^32 hashes / 1e18 hps
        r = simulate(2**46, hash_rate_hps=1e18)
        self.assertAlmostEqual(r["expected_seconds"] / (2**78 / 1e18), 1.0, places=6)


class TestMidstatePath(unittest.TestCase):
    def test_midstate_path_matches_full_hash(self):
        import hashlib

        from models.sha256 import midstate

        wire = easy_header().serialize()
        via_midstate = pow_h.sha256d_from_midstate(
            midstate(wire[:64]), pow_h.header_tail_block(wire[64:])
        )
        self.assertEqual(via_midstate, hashlib.sha256(hashlib.sha256(wire).digest()).digest())

    def test_tail_block_is_one_padded_block(self):
        block = pow_h.header_tail_block(bytes(16))
        self.assertEqual(len(block), 64)
        self.assertEqual(int.from_bytes(block[-8:], "big"), 80 * 8)

    def test_tail_block_rejects_wrong_length(self):
        for bad in (bytes(15), bytes(17)):
            with self.assertRaises(ValueError):
                pow_h.header_tail_block(bad)


class TestMeasureRate(unittest.TestCase):
    def test_both_rates_are_positive_and_midstate_faster(self):
        r = pow_h.measure_pow_rate(budget_s=0.15)
        self.assertGreater(r["naive_hps"], 0)
        self.assertGreater(r["midstate_hps"], r["naive_hps"])
        self.assertLess(r["midstate_speedup"], 4.0)


if __name__ == "__main__":
    unittest.main()
