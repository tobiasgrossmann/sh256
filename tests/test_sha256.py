import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import hashlib

from models import sha256 as mine

FIPS_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
FIPS_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
# 1,000,000 x 'a', the FIPS 180-4 long-message vector
FIPS_MILLION_A = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"

BOUNDARY_LENGTHS = [0, 1, 7, 8, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 191, 192]


class TestDerivedConstants(unittest.TestCase):
    def test_prime_list_tail(self):
        self.assertEqual(mine._primes(64)[-1], 311)

    def test_lengths(self):
        self.assertEqual(len(mine.K), 64)
        self.assertEqual(len(mine.IV), 8)

    def test_all_constants_in_word_range(self):
        for v in mine.K + mine.IV:
            self.assertEqual(v, v & mine.MASK32)
            self.assertNotEqual(v, 0)

    def test_iv_matches_fips(self):
        self.assertEqual(
            mine.IV,
            [
                0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
            ],
        )

    def test_round_constants_are_distinct_and_sorted_by_construction(self):
        self.assertEqual(len(set(mine.K)), 64)


class TestKnownAnswers(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(mine.sha256(b"").hex(), FIPS_EMPTY)

    def test_abc(self):
        self.assertEqual(mine.sha256(b"abc").hex(), FIPS_ABC)

    def test_million_a(self):
        self.assertEqual(mine.sha256(b"a" * 1_000_000).hex(), FIPS_MILLION_A)

    def test_padding_boundaries_against_hashlib(self):
        for n in BOUNDARY_LENGTHS:
            with self.subTest(length=n):
                data = bytes(range(256)) * (n // 256) + bytes(n % 256)
                data = data[:n]
                self.assertEqual(mine.sha256(data).hex(), hashlib.sha256(data).hexdigest())

    def test_random_against_hashlib(self):
        import random

        rng = random.Random(20261203)
        for _ in range(200):
            n = rng.randrange(0, 700)
            data = bytes(rng.randrange(256) for _ in range(n))
            self.assertEqual(mine.sha256(data).hex(), hashlib.sha256(data).hexdigest())


class TestPadding(unittest.TestCase):
    def test_padded_length_is_block_multiple(self):
        for n in range(0, 200):
            self.assertEqual(len(mine._pad(b"a" * n)) % 64, 0)

    def test_two_padding_cases(self):
        self.assertEqual(len(mine._pad(b"a" * 55)), 64)
        self.assertEqual(len(mine._pad(b"a" * 56)), 128)

    def test_length_field_is_bit_length_big_endian(self):
        padded = mine._pad(b"abc")
        self.assertEqual(int.from_bytes(padded[-8:], "big"), 24)


class TestMidstate(unittest.TestCase):
    def test_midstate_equals_state_after_first_block(self):
        data = bytes(range(64))
        self.assertEqual(
            mine.midstate(data), mine.state_to_bytes(mine.compress(tuple(mine.IV), data))
        )

    def test_midstate_requires_whole_blocks(self):
        with self.assertRaises(ValueError):
            mine.midstate(b"short")


class TestReducedRounds(unittest.TestCase):
    def test_full_rounds_matches_padded_path_on_whole_blocks(self):
        data = bytes(range(64))
        self.assertEqual(
            mine.sha256(data, rounds=64), mine.sha256(data, rounds=64, state=tuple(mine.IV))
        )

    def test_round_counts_differ(self):
        data = bytes(range(64))
        digests = {mine.sha256(data, rounds=r).hex() for r in (1, 8, 16, 32, 64)}
        self.assertEqual(len(digests), 5)

    def test_rejects_out_of_range_rounds(self):
        for bad in (0, 65):
            with self.assertRaises(ValueError):
                mine.compress(tuple(mine.IV), bytes(64), rounds=bad)

    def test_reduced_rounds_requires_whole_blocks(self):
        with self.assertRaises(ValueError):
            mine.sha256(b"partial", rounds=8)


class TestCompressionInterface(unittest.TestCase):
    def test_rejects_wrong_block_size(self):
        with self.assertRaises(ValueError):
            mine.compress(tuple(mine.IV), bytes(63))

    def test_state_round_trip(self):
        st = tuple(range(0x11111111, 0x11111111 + 8))
        self.assertEqual(mine.bytes_to_state(mine.state_to_bytes(st)), st)

    def test_double_sha256(self):
        self.assertEqual(mine.sha256d(b"abc").hex(), hashlib.sha256(hashlib.sha256(b"abc").digest()).hexdigest())


if __name__ == "__main__":
    unittest.main()
