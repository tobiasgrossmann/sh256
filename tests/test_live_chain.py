"""Opt-in live network test. Not part of the default run.

    SEC_LIVE_TESTS=1 python3 -m unittest discover -s tests -t .

Checks the harness against the live chain so that an API change or a drift in the
compact-target encoding fails here rather than in front of a client.
"""

import json
import os
import sys
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import pow_harness as pow_h

BASE = os.environ.get("SEC_ESPLORA_URL", "https://mempool.space/api")
LIVE = os.environ.get("SEC_LIVE_TESTS") == "1"


def get(path: str, timeout: int = 30):
    with urllib.request.urlopen(f"{BASE}{path}", timeout=timeout) as resp:
        return json.loads(resp.read())


def get_text(path: str, timeout: int = 30) -> str:
    with urllib.request.urlopen(f"{BASE}{path}", timeout=timeout) as resp:
        return resp.read().decode()


@unittest.skipUnless(LIVE, "set SEC_LIVE_TESTS=1 to hit the live chain")
class TestLiveChain(unittest.TestCase):
    def test_tip_headers_verify(self):
        tip = int(get_text("/blocks/tip/height"))
        for height in (tip, tip - 1):
            with self.subTest(height=height):
                digest = get_text(f"/block-height/{height}")
                raw = bytes.fromhex(get_text(f"/block/{digest}/header"))
                header = pow_h.parse_header(raw)
                self.assertEqual(header.block_hash(), digest)
                self.assertTrue(header.meets_target())

    def test_parent_links_at_tip(self):
        tip = int(get_text("/blocks/tip/height"))
        parent_hash = get_text(f"/block-height/{tip - 1}")
        raw = bytes.fromhex(get_text(f"/block/{get_text(f'/block-height/{tip}')}/header"))
        self.assertEqual(pow_h.parse_header(raw).prev_block, parent_hash)

    def test_difficulty_and_hashrate_are_self_consistent(self):
        """At live difficulty and live hashrate, the network must produce ~600 s blocks.

        If this fails, either the target math or the endpoint reading is wrong; both
        would invalidate every downstream capability estimate.
        """
        stats = get("/v1/mining/hashrate/1m")
        diff = stats["currentDifficulty"]
        rate = stats["currentHashrate"]
        self.assertGreater(diff, 2**40, "live difficulty implausibly low; endpoint changed?")
        self.assertGreater(rate, 1e20, "live hashrate implausibly low; endpoint changed?")
        self.assertLess(diff, 2**60, "live difficulty implausibly high; endpoint changed?")
        block_seconds = pow_h.seconds_to_block(diff, rate)
        self.assertAlmostEqual(block_seconds / 600.0, 1.0, delta=0.25)

    def test_fixture_difficulty_is_below_live_difficulty(self):
        stats = get("/v1/mining/hashrate/1m")
        with open(os.path.join(os.path.dirname(__file__), "fixtures", "blocks.jsonl"), encoding="utf-8") as fh:
            fixtures = [json.loads(line) for line in fh if line.strip()]
        newest = max(fixtures, key=lambda f: f["height"])
        newest_diff = pow_h.difficulty(pow_h.parse_header(bytes.fromhex(newest["header"])).target())
        self.assertLess(newest_diff, stats["currentDifficulty"])


if __name__ == "__main__":
    unittest.main()
