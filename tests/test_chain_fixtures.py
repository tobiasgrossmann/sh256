"""Offline verification against real chain data.

The only tests that can catch an implementation that is wrong but internally
consistent: block 800,000 does not care what our code thinks SHA-256 is.
Fixtures were fetched from the mempool.space Esplora API on 2026-12-03.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import pow_harness as pow_h

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "blocks.jsonl")


def load_fixtures():
    with open(FIXTURES, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class TestAgainstRealBlocks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blocks = load_fixtures()

    def test_fixtures_present(self):
        self.assertGreaterEqual(len(self.blocks), 4)
        self.assertIn(0, [b["height"] for b in self.blocks])

    def test_header_round_trips_through_parse(self):
        for b in self.blocks:
            with self.subTest(height=b["height"]):
                raw = bytes.fromhex(b["header"])
                self.assertEqual(pow_h.parse_header(raw).serialize(), raw)

    def test_our_hash_matches_the_chains(self):
        for b in self.blocks:
            with self.subTest(height=b["height"]):
                header = pow_h.parse_header(bytes.fromhex(b["header"]))
                self.assertEqual(header.block_hash(), b["hash"])

    def test_real_headers_satisfy_their_own_target(self):
        for b in self.blocks:
            with self.subTest(height=b["height"]):
                header = pow_h.parse_header(bytes.fromhex(b["header"]))
                self.assertTrue(header.meets_target())
                self.assertLess(header.hash_int(), header.target())

    def test_genesis_target_and_difficulty(self):
        genesis = next(b for b in self.blocks if b["height"] == 0)
        header = pow_h.parse_header(bytes.fromhex(genesis["header"]))
        self.assertEqual(header.bits, 0x1D00FFFF)
        self.assertAlmostEqual(pow_h.difficulty(header.target()), 1.0)

    def test_difficulty_grows_with_height(self):
        by_height = {b["height"]: pow_h.parse_header(bytes.fromhex(b["header"])) for b in self.blocks}
        heights = sorted(by_height)
        diffs = [pow_h.difficulty(by_height[h].target()) for h in heights]
        self.assertEqual(diffs, sorted(diffs))

    def test_adjacent_blocks_link(self):
        by_height = {b["height"]: pow_h.parse_header(bytes.fromhex(b["header"])) for b in self.blocks}
        pairs = [h for h in by_height if h + 1 in by_height]
        if not pairs:
            self.skipTest("fixtures are not adjacent, no parent link to check")
        for h in pairs:
            with self.subTest(height=h + 1):
                self.assertEqual(by_height[h + 1].prev_block, by_height[h].block_hash())


if __name__ == "__main__":
    unittest.main()
