"""WP10's guarantees: the null is exact, the detector fires, the families are what they say.

WP10 separates *freedom* (how many headers a miner may present, about 2^109 measured) from
*work* (how many the target demands, 2^79.04 on the newest fixture), and then measures
whether any free field carries structure a search could exploit. The measurement is one
statistic — best-of-k depth against the order statistic of an exponential — so three things
must be true before "the header fields are flat" means anything.

  1. the null is derived and checked where a closed form exists (k = 2) and by Monte Carlo
     elsewhere, because a wrong null makes every z on the real data meaningless;
  2. the detector fires on shifts and selections I choose, including a selection made on
     real SHA-256d output, and stays quiet when I plant nothing;
  3. the free-field families really do vary only the field they name, and really stay
     inside the timestamp rule whose width they are counted as.

A negative is then worth exactly `resolution_bits`, printed, not implied.

The bigger scan, still under a second:

    SEC_SLOW=1 python3 -m unittest discover -s tests -t .
"""

from __future__ import annotations

import json
import math
import os
import random
import statistics
import sys
import unittest
from dataclasses import replace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import pow_harness as pow_h
from models.pow_harness import BlockHeader, parse_header
from models.wp10_freebits import (
    EXTRANONCE_CONVENTION_BYTES,
    FAMILIES,
    LN2,
    MTP_LAG_S,
    MAX_BLOCK_BASE_BYTES,
    MAX_BLOCK_WEIGHT_WU,
    TWO_HOURS_S,
    TIMESTAMP_WINDOW_S,
    WU_PER_BASE_BYTE,
    budget,
    extranonce_freedom_bits,
    depth_bits,
    enumerable_bits,
    expected_best_depth_bits,
    best_depth_sigma_bits,
    best_of_batch_z,
    cherry_picked_z,
    headroom_bytes,
    mean_depth_z,
    reduced_round_hash,
    resolution_bits,
    scan_field,
    stand_in_merkle_root,
    timestamp_freedom_bits,
    work_bits_of,
)

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "blocks.jsonl")
SEED = 20261204
SLOW = os.environ.get("SEC_SLOW") == "1"
LIVE = os.environ.get("SEC_LIVE_TESTS") == "1"


def fixtures() -> list[dict]:
    with open(FIXTURES, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def newest() -> tuple[int, BlockHeader]:
    row = max(fixtures(), key=lambda f: f["height"])
    return row["height"], parse_header(bytes.fromhex(row["header"]))


def exp_sample(rng: random.Random) -> float:
    """One Exp(rate ln2) draw: -log2(U)."""
    return -math.log(rng.random()) / LN2


class TestTheNullIsExact(unittest.TestCase):
    """A z-score is only as honest as the null it is divided by."""

    def test_depth_of_the_endpoints(self):
        self.assertAlmostEqual(depth_bits(2**255), 1.0, places=12)
        self.assertAlmostEqual(depth_bits(2**254), 2.0, places=12)
        self.assertAlmostEqual(depth_bits(2**256 - 1), 0.0, delta=1e-9)
        self.assertEqual(depth_bits(0), 256.0)

    def test_mean_of_the_null_is_one_over_ln2(self):
        rng = random.Random(SEED)
        n = 40_000
        mean = sum(exp_sample(rng) for _ in range(n)) / n
        self.assertAlmostEqual(mean, 1.0 / LN2, delta=4 / LN2 / math.sqrt(n))

    def test_best_of_two_closed_form(self):
        # E[max(X1,X2)] for Exp(lambda) is (1 + 1/2)/lambda; sd^2 is (1 + 1/4)/lambda^2.
        self.assertAlmostEqual(expected_best_depth_bits(2), 1.5 / LN2, places=10)
        self.assertAlmostEqual(best_depth_sigma_bits(2) ** 2, 1.25 / LN2**2, places=10)

    def test_best_of_k_matches_monte_carlo(self):
        for k in (8, 64, 256):
            rng = random.Random(SEED + k)
            batches = 2000
            bests = [max(exp_sample(rng) for _ in range(k)) for _ in range(batches)]
            se = best_depth_sigma_bits(k) / math.sqrt(batches)
            with self.subTest(k=k):
                self.assertAlmostEqual(
                    sum(bests) / batches, expected_best_depth_bits(k), delta=4.5 * se
                )
                var = sum((b - sum(bests) / batches) ** 2 for b in bests) / (batches - 1)
                self.assertAlmostEqual(
                    math.sqrt(var), best_depth_sigma_bits(k), delta=4.5 * best_depth_sigma_bits(k) / math.sqrt(2 * batches)
                )

    def test_z_of_its_own_expectation_is_zero(self):
        k = 64
        self.assertAlmostEqual(
            best_of_batch_z([expected_best_depth_bits(k)] * k, batch_size=k), 0.0, places=9
        )
        self.assertEqual(best_of_batch_z([1.0], batch_size=k), 0.0)
        self.assertEqual(best_of_batch_z([1.0, 2.0], batch_size=1), 0.0)

    def test_mean_z_of_the_null_is_zero(self):
        self.assertAlmostEqual(mean_depth_z(1.0 / LN2, 1000), 0.0, places=9)
        self.assertEqual(mean_depth_z(1.0, 1), 0.0)


class TestTheDetectorFires(unittest.TestCase):
    """Plant an advantage of a size I chose; the statistic has to report it."""

    def test_fires_on_a_shift_i_planted(self):
        k, batches = 256, 400
        for shift in (0.5, 2.0, 10.0):
            rng = random.Random(SEED)
            bests = [max(exp_sample(rng) for _ in range(k)) + shift for _ in range(batches)]
            z = best_of_batch_z(bests, batch_size=k)
            nominal = shift / (best_depth_sigma_bits(k) / math.sqrt(batches))
            with self.subTest(shift=shift):
                self.assertGreater(z, 3.0)
                self.assertLess(abs(z - nominal), 6.0)

    def test_quiet_when_nothing_is_planted(self):
        k, batches, seeds = 128, 32, 100
        fired = 0
        for s in range(seeds):
            rng = random.Random(SEED + 7919 * s)
            bests = [max(exp_sample(rng) for _ in range(k)) for _ in range(batches)]
            if abs(best_of_batch_z(bests, batch_size=k)) > 6.0:
                fired += 1
        # Six sigma over 200 independent scans: one fire would already be a defect.
        self.assertEqual(fired, 0, f"{fired}/{seeds} blank scans fired")

    def test_resolution_is_the_floor_not_a_claim(self):
        # What this design can and cannot rule out, in bits, stated as a number.
        self.assertLess(resolution_bits(batches=256, batch_size=256), 1.0)
        self.assertGreater(resolution_bits(batches=256, batch_size=256), 0.0)
        self.assertLess(
            resolution_bits(batches=4096, batch_size=256),
            resolution_bits(batches=256, batch_size=256),
        )

    def test_fires_on_a_selection_made_on_real_hashes(self):
        """Selection on the outcome, through the real hashing path.

        Takes the deepest members of a pool and hands them to the scan as if they were a
        free field. If this does not fire, the chain is deaf and every negative below it is
        unmeasured.
        """
        height, base = newest()
        z = cherry_picked_z(base)
        self.assertGreater(z, 6.0, "the chain failed to notice cherry-picked depths")

    def test_fires_on_a_header_whose_rounds_have_not_mixed(self):
        """The same scan on a four-round tail: not flat, by construction.

        WP3 established which message words reach the PoW word at a given depth; at four
        rounds of the tail the nonce has barely entered, so the family is lumpy and the
        best-of-k statistic sees it. Eight rounds and deeper read flat, which is the point
        of choosing the shallow one as the lever.
        """
        height, base = newest()
        shallow = scan_field(
            base, "nonce", height=height, batches=64, batch_size=64,
            hash_of=reduced_round_hash(4),
        )
        self.assertEqual(shallow.verdict(), "STRUCTURE")
        self.assertGreater(abs(shallow.batch_best_z), 6.0)
        # The sign is the informative half: the maxima are *depressed*, 2.78 bits under the
        # null at this design size. An unmixed header has no lucky members, so this is structure of the wrong shape
        # for a shortcut. Pinning the direction keeps a future flip from being read as success.
        self.assertLess(shallow.batch_best_z, 0.0)
        full = scan_field(base, "nonce", height=height, batches=64, batch_size=64)
        self.assertEqual(full.verdict(), "flat")


class TestTheFamiliesAreWhatTheySay(unittest.TestCase):
    """The counted freedom and the hashed freedom must be the same freedom."""

    def setUp(self):
        self.height, self.base = newest()

    def test_every_field_is_deterministic(self):
        for name, family in FAMILIES.items():
            with self.subTest(field=name):
                self.assertEqual(
                    family.build(self.base, 12345), family.build(self.base, 12345)
                )
                self.assertNotEqual(family.build(self.base, 0), family.build(self.base, 1))

    def test_nonce_field_varies_only_the_nonce(self):
        moved = replace(self.base, nonce=7)
        self.assertEqual(FAMILIES["nonce"].build(self.base, 7), moved)
        self.assertEqual(pow_h.sha256d(FAMILIES["nonce"].build(self.base, 2**32).serialize()),
                         pow_h.sha256d(FAMILIES["nonce"].build(self.base, 0).serialize()))

    def test_merkle_field_varies_only_the_root_and_resets_the_nonce(self):
        for i in (0, 1, 999):
            got = FAMILIES["merkle_root"].build(self.base, i)
            self.assertEqual(got.nonce, 0)
            self.assertEqual(got.prev_block, self.base.prev_block)
            self.assertEqual(got.bits, self.base.bits)
            self.assertEqual(len(bytes.fromhex(got.merkle_root)), 32)
        self.assertNotEqual(stand_in_merkle_root(0), stand_in_merkle_root(1))

    def test_timestamp_field_stays_inside_the_rule_it_is_counted_as(self):
        window = int(TWO_HOURS_S + MTP_LAG_S)
        seen = set()
        for i in range(window):
            got = FAMILIES["timestamp"].build(self.base, i)
            self.assertGreater(got.timestamp, self.base.timestamp)
            self.assertLessEqual(got.timestamp, self.base.timestamp + window)
            seen.add(got.timestamp)
        self.assertEqual(len(seen), window, "window width does not match the counted bits")
        self.assertAlmostEqual(
            math.log2(window), timestamp_freedom_bits(), places=12
        )

    def test_a_finite_field_buys_observations_not_samples(self):
        """The null is divided by the members a field can supply, not by the hashes spent.

        7,808 samples of the 7,800-value timestamp field are 7,800 observations. Counting
        them as 7,808 tightens the standard error by three and would let a flat field look
        measured to six sigma.
        """
        size = 64
        batches = TIMESTAMP_WINDOW_S // size + 1
        ts = scan_field(self.base, "timestamp", height=self.height, batches=batches, batch_size=size)
        self.assertGreater(ts.hashes, TIMESTAMP_WINDOW_S)
        self.assertEqual(ts.effective_samples, TIMESTAMP_WINDOW_S)
        self.assertEqual(ts.effective_k, size)
        wide = scan_field(self.base, "nonce", height=self.height, batches=batches, batch_size=size)
        self.assertEqual(wide.effective_samples, wide.hashes)

    def test_counted_freedom_is_the_sum_of_the_fields(self):
        self.assertAlmostEqual(
            enumerable_bits(timestamp_window_s=1024.0, extranonce_bits=64.0, version_bits=1.0),
            32 + 64 + 10 + 1,
            places=10,
        )


class TestTheRealFieldsAreFlat(unittest.TestCase):
    """The measurement itself, on a real header at full depth."""

    def setUp(self):
        self.height, self.base = newest()
        self.batches = 1024 if SLOW else 128
        self.batch_size = 256 if SLOW else 128

    def test_all_three_fields_read_flat(self):
        for field in ("nonce", "merkle_root", "timestamp"):
            run = scan_field(
                self.base, field, height=self.height,
                batches=self.batches, batch_size=self.batch_size,
            )
            with self.subTest(field=field):
                self.assertEqual(run.hashes, self.batches * self.batch_size)
                self.assertEqual(run.verdict(), "flat", f"{field} z={run.batch_best_z:.2f}")
                self.assertLess(abs(run.mean_z), 6.0)
                self.assertGreater(run.work_bits, run.resolution_bits)

    def test_genesis_header_is_the_easy_case(self):
        """The 2^32-work header exists in the corpus; the scan must not mistake easy for flat."""
        row = min(fixtures(), key=lambda f: f["height"])
        header = parse_header(bytes.fromhex(row["header"]))
        self.assertAlmostEqual(work_bits_of(header), 32.0, places=9)
        run = scan_field(header, "nonce", height=0, batches=64, batch_size=64)
        self.assertEqual(run.verdict(), "flat")


class TestTheBudget(unittest.TestCase):
    """Freedom against work, and what each of the two rates says about the premise."""

    def setUp(self):
        self.height, self.base = newest()
        # Measured here, not transcribed: every seconds figure below is work/rate, so an
        # invented rate silently becomes an invented age of the universe.
        self.laptop_hps = pow_h.measure_pow_rate(budget_s=0.2)["midstate_hps"]
        # The network rate a unit test can have is the one implied by the fixture's own
        # difficulty at the protocol's nominal pace. The real endpoint figure is measured
        # in TestLiveFreebits; using it here would make the assertion depend on the network.
        self.target_block_s = 600.0
        self.network_hps = pow_h.hashes_from_difficulty(
            pow_h.difficulty(self.base.target())
        ) / self.target_block_s

    def test_work_bits_track_the_fixture(self):
        work = work_bits_of(self.base)
        self.assertGreater(work, 78.0)
        self.assertLess(work, 80.0)
        # report.py's headline: about 2^79 hashes per block at live difficulty.
        self.assertAlmostEqual(work, 79.0, delta=1.0)

    def test_nonce_field_alone_cannot_mine_a_modern_block(self):
        b = budget(self.base, height=self.height, laptop_hps=self.laptop_hps,
                   network_hps=self.network_hps)
        self.assertFalse(b.nonce_field_only_sufficient)
        self.assertGreater(b.work_bits - b.nonce_bits, 40.0)

    def test_freedom_exceeds_work_while_time_still_exceeds_the_universe(self):
        """The whole shape of the premise, in two lines of arithmetic.

        A miner can present more distinct headers than the target demands trials, and is
        still two billion years from a block. Freedom is not the constraint.
        """
        b = budget(self.base, height=self.height, laptop_hps=self.laptop_hps,
                   network_hps=self.network_hps)
        self.assertGreater(b.freedom_surplus_bits, 20.0)
        years = b.laptop_seconds / (365.25 * 86400)
        self.assertGreater(years, 1e9)
        # Relative, not places: at 10^12 seconds a decimal-place tolerance is a few ulps, so it
        # compares rounding error instead of the claim.
        self.assertAlmostEqual(
            math.log2(b.laptop_seconds / (2.0**b.work_bits / self.laptop_hps)), 0.0, places=9
        )

    def test_the_implied_network_pace_is_the_target_pace_and_the_laptop_is_nothing_like_it(self):
        """Plumbing identity: divide the same work by the implied rate and 600 s comes back.

        The real hashrate is not a unit-test input. It belongs in TestLiveFreebits, where an
        endpoint can disagree and the suite notices.
        """
        b = budget(self.base, height=self.height, laptop_hps=self.laptop_hps,
                   network_hps=self.network_hps)
        self.assertAlmostEqual(b.network_seconds, self.target_block_s, places=6)
        self.assertGreater(b.laptop_seconds / b.network_seconds, 1e13)
        # Relative for the same reason: the ratio here is 2e17, and places=1 meant four ulps was
        # a failure. It failed on one run of the suite and passed on the next.
        self.assertAlmostEqual(
            math.log2((b.laptop_seconds / b.network_seconds) / (self.network_hps / self.laptop_hps)),
            0.0,
            places=9,
        )

    def test_extranonce_convention_binds_before_the_block_does(self):
        # A block this full still has 2,500 bytes of coinbase headroom; a pool spends 8.
        self.assertEqual(
            EXTRANONCE_CONVENTION_BYTES * 8.0, extranonce_freedom_bits(MAX_BLOCK_WEIGHT_WU - 10_000)
        )
        self.assertEqual(EXTRANONCE_CONVENTION_BYTES * 8.0, extranonce_freedom_bits())
        # Headroom of 2 bytes gives 2 bytes of freedom, not the convention's 8.
        self.assertEqual(
            2.0 * 8.0,
            extranonce_freedom_bits(MAX_BLOCK_WEIGHT_WU - 2 * WU_PER_BASE_BYTE),
        )
        # A block at the limit cannot create freedom the block does not have.
        self.assertEqual(0.0, extranonce_freedom_bits(MAX_BLOCK_WEIGHT_WU))

    def test_version_bits_are_not_counted_by_default(self):
        b = budget(self.base, height=self.height, laptop_hps=self.laptop_hps,
                   network_hps=self.network_hps)
        self.assertEqual(b.version_bits, 0.0)
        rolled = budget(self.base, height=self.height, laptop_hps=self.laptop_hps,
                        network_hps=self.network_hps, version_bits=24.0)
        self.assertAlmostEqual(rolled.freedom_bits - b.freedom_bits, 24.0, places=9)



def _get_text(path: str) -> str:
    import urllib.request

    base_url = os.environ.get("SEC_ESPLORA_URL", "https://mempool.space/api")
    with urllib.request.urlopen(f"{base_url}{path}", timeout=30) as resp:
        return resp.read().decode()


def _get(path: str):
    return json.loads(_get_text(path))


@unittest.skipUnless(LIVE, "set SEC_LIVE_TESTS=1 to hit the live chain")
class TestLiveFreebits(unittest.TestCase):
    """The counted widths, and the block-size premise behind one of them, against the live chain.

        SEC_LIVE_TESTS=1 python3 -m unittest tests.test_wp10_freebits -v

    Cheap endpoints only: /block/{digest} returns the whole transaction list, hundreds of KB,
    while /v1/blocks carries size and weight for the blocks near the tip in one 30 KB response.
    """

    def test_the_limit_that_binds_is_weight_not_serialized_bytes(self):
        """The premise under the extraNonce count, read off 15 real blocks.

        An earlier revision of wp10_freebits.py capped the *serialized* block at 1,000,000 bytes.
        The 15 blocks sampled on 2026-12-04 serialize to 1,549,747-1,771,580 bytes, so that
        premise was wrong; the byte figure is the witness-stripped base size instead. Fullness is
        printed rather than asserted, because a quiet mempool can make any block small.
        """
        blocks = _get("/v1/blocks")
        self.assertGreaterEqual(len(blocks), 10, "endpoint shape changed")
        for b in blocks:
            with self.subTest(height=b["height"]):
                self.assertLessEqual(
                    b["weight"],
                    MAX_BLOCK_WEIGHT_WU,
                    "the weight limit this file states is contradicted by a real block",
                )
                # weight = 3 x base + serialized, so the base size is recoverable, and integral.
                self.assertEqual((b["weight"] - b["size"]) % 3, 0)
                base = (b["weight"] - b["size"]) // 3
                self.assertGreater(base, pow_h.HEADER_BYTES)
                self.assertLessEqual(base, b["size"], "base size cannot exceed serialized size")
                self.assertLessEqual(base, MAX_BLOCK_BASE_BYTES)

        weights = [b["weight"] for b in blocks]
        room = [headroom_bytes(w) for w in weights]
        self.assertGreater(
            statistics.median(room),
            EXTRANONCE_CONVENTION_BYTES,
            f"the median block leaves {statistics.median(room)} B of coinbase headroom",
        )
        print(
            f"\n  {len(blocks)} live blocks: serialized {min(b['size'] for b in blocks):,}"
            f"-{max(b['size'] for b in blocks):,} B; weight {min(weights):,}-{max(weights):,} WU;"
            f" coinbase headroom {min(room):,}-{max(room):,} B"
        )

    def test_the_window_and_the_pace_of_a_live_block(self):
        tip = int(_get_text("/blocks/tip/height"))
        digest = _get_text(f"/block-height/{tip}")
        raw = bytes.fromhex(_get_text(f"/block/{digest}/header"))
        header = parse_header(raw)
        self.assertTrue(header.meets_target())

        blocks = _get("/v1/blocks")
        near = min(blocks, key=lambda b: abs(b["height"] - tip))
        self.assertLessEqual(abs(near["height"] - tip), 2, "the block-size sample missed the tip")

        # The timestamp window a live miner really has: two-hour lead plus the median lag.
        stamps = []
        for h in range(tip - 11, tip + 1):
            d = _get_text(f"/block-height/{h}")
            stamps.append(parse_header(bytes.fromhex(_get_text(f"/block/{d}/header"))).timestamp)
        median_prev = sorted(stamps[:-1])[len(stamps[:-1]) // 2]
        window = (stamps[-1] + TWO_HOURS_S) - (median_prev + 1)
        self.assertGreater(window, 7200 - 3600)
        self.assertLess(window, TWO_HOURS_S + 6 * 3600)
        self.assertGreater(math.log2(window), 12.0)

        # The one rate this test can measure rather than imply, on the header just fetched.
        rate = _get("/v1/mining/hashrate/1m")["currentHashrate"]
        laptop_hps = pow_h.measure_pow_rate(budget_s=0.2)["midstate_hps"]
        live = budget(header, height=tip, laptop_hps=laptop_hps, network_hps=rate,
                      block_weight_wu=near["weight"])
        self.assertFalse(live.nonce_field_only_sufficient)
        self.assertLess(live.network_seconds, 4 * 3600)
        self.assertGreater(live.laptop_seconds / (365.25 * 86400), 1e9)


if __name__ == "__main__":
    unittest.main()
