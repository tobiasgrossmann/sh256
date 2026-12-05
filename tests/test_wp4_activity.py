"""Tests for the WP4 activity measurements and the round trace they depend on.

The assertions here encode measured facts, not hopes: if a change to `compress`
moves the saturation round or breaks the trace/feed-forward relation, these fail and
every downstream number in PROGRESS.md and best-known-bounds.md has to be re-run.
"""

from __future__ import annotations

import random
import unittest

from models.sha256 import BLOCK_BYTES, IV, MASK32, compress
from models.wp4_activity import (
    avalanche_profile,
    activity_profile,
    extinction_round,
    popcount,
    saturation_round,
    schedule_fan_in,
    schedule_influence,
)

QUICK = 96


def random_block(rng: random.Random) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(BLOCK_BYTES))


class TestTrace(unittest.TestCase):
    """`compress(trace=True)` must be the same function, not a parallel implementation."""

    def setUp(self) -> None:
        self.rng = random.Random(1)
        self.state = tuple(self.rng.getrandbits(32) for _ in range(8))
        self.block = random_block(self.rng)

    def test_trace_final_matches_untouched_call(self) -> None:
        for rounds in (1, 2, 7, 16, 32, 63, 64):
            final, hist = compress(self.state, self.block, rounds=rounds, trace=True)
            self.assertEqual(final, compress(self.state, self.block, rounds=rounds))
            self.assertEqual(len(hist), rounds)
            # Last trace entry is the pre-feed-forward state; the output is that
            # state added back into the input state, word by word.
            self.assertEqual(
                final,
                tuple((s + v) & MASK32 for s, v in zip(self.state, hist[-1])),
                f"feed-forward relation broken at rounds={rounds}",
            )

    def test_trace_is_per_round_not_per_word(self) -> None:
        _, hist = compress(self.state, self.block, rounds=5, trace=True)
        for entry in hist:
            self.assertEqual(len(entry), 8)

    def test_trace_off_by_default(self) -> None:
        self.assertIsInstance(compress(self.state, self.block, rounds=3), tuple)

    def test_trace_all_words_change(self) -> None:
        # The trace must not be silently returning the initial state every round.
        _, hist = compress(self.state, self.block, rounds=8, trace=True)
        self.assertTrue(any(entry != self.state for entry in hist))


class TestScheduleClosure(unittest.TestCase):
    """Exact properties of the message schedule — no sampling, no tolerance."""

    def test_every_input_word_reaches_the_last_schedule_word(self) -> None:
        for w in range(16):
            self.assertIn(63, schedule_influence(w), f"W{w} does not reach W63")

    def test_influence_is_reflexive_and_local_at_first(self) -> None:
        self.assertEqual(next(iter(schedule_influence(0, length=16))), 0)
        for w in range(16):
            self.assertEqual(
                set(schedule_influence(w, length=16)), {w},
                "no input word may touch another input word's schedule slot",
            )

    def test_fan_in_grows_to_all_sixteen_inputs(self) -> None:
        self.assertEqual(schedule_fan_in(16), frozenset({0, 1, 9, 14}))
        self.assertEqual(schedule_fan_in(31), frozenset(range(16)))
        self.assertEqual(schedule_fan_in(63), frozenset(range(16)))

    def test_fan_in_is_monotone_in_the_recurrence(self) -> None:
        # A schedule word's dependencies are the union of its parents' dependencies.
        for i in range(32, 64):
            union: set[int] = set()
            for p in (i - 16, i - 15, i - 7, i - 2):
                union |= set(schedule_fan_in(p))
            self.assertEqual(set(schedule_fan_in(i)), union)

    def test_input_rejection(self) -> None:
        for bad in (-1, 16, 100):
            with self.assertRaises(ValueError):
                schedule_influence(bad)
        with self.assertRaises(ValueError):
            schedule_fan_in(64)


class TestActivityProfile(unittest.TestCase):
    def setUp(self) -> None:
        self.rows = activity_profile((0,), samples=QUICK)

    def test_covers_all_rounds(self) -> None:
        self.assertEqual(len(self.rows), 64)
        self.assertEqual(self.rows[0]["round"], 1)
        self.assertEqual(self.rows[-1]["round"], 64)

    def test_a_word_zero_difference_is_visible_immediately(self) -> None:
        self.assertGreater(self.rows[0]["mean_bits"], 0.0)
        self.assertEqual(self.rows[0]["zero_frac"], 0.0)

    def test_a_word_15_difference_is_invisible_until_round_16(self) -> None:
        """The schedule and the rounds are aligned: W15 is consumed by round 16."""
        rows = activity_profile((15,), samples=QUICK)
        for row in rows[:15]:
            self.assertEqual(row["mean_bits"], 0.0, f"leaked at round {row['round']}")
        self.assertGreater(rows[15]["mean_bits"], 0.0)

    def test_state_is_saturated_by_round_four(self) -> None:
        """Measured diffusion depth. If this moves, the §4 argument needs rewriting."""
        self.assertEqual(saturation_round(self.rows), 4)
        self.assertGreaterEqual(self.rows[3]["mean_words"], 8.0)

    def test_difference_never_becomes_invisible_again(self) -> None:
        for row in self.rows[3:]:
            self.assertEqual(row["zero_frac"], 0.0)

    def test_stays_unbiased_to_the_end(self) -> None:
        for row in self.rows[4:]:
            self.assertAlmostEqual(row["mean_bits"], 128.0, delta=4.0)

    def test_deterministic_for_a_seed(self) -> None:
        again = activity_profile((0,), samples=QUICK)
        self.assertEqual(
            [r["mean_bits"] for r in self.rows], [r["mean_bits"] for r in again]
        )

    def test_saturation_lags_for_late_words(self) -> None:
        early = saturation_round(activity_profile((0,), samples=QUICK))
        late = saturation_round(activity_profile((15,), samples=QUICK))
        self.assertLess(early, late)

    def test_extinction_round_defined(self) -> None:
        self.assertEqual(extinction_round(self.rows), 1)

    def test_iv_base_state_behaves_like_random_states(self) -> None:
        iv_rows = activity_profile((0,), samples=QUICK, base_state=tuple(IV))
        self.assertEqual(saturation_round(iv_rows), 4)


class TestAvalanche(unittest.TestCase):
    def setUp(self) -> None:
        self.rows = avalanche_profile(samples=QUICK)

    def test_full_round_output_difference_is_unbiased(self) -> None:
        self.assertAlmostEqual(self.rows[-1]["mean_bits"], 128.0, delta=6.0)

    def test_grows_monotonically_only_over_the_first_rounds(self) -> None:
        first = [r["mean_bits"] for r in self.rows[:4]]
        self.assertEqual(first, sorted(first))

    def test_popcount_helper(self) -> None:
        self.assertEqual(popcount(0), 0)
        self.assertEqual(popcount(MASK32), 32)
        self.assertEqual(popcount((1 << 100) - 1), 100)


class TestNothingIsHardcoded(unittest.TestCase):
    """Guard against the classic failure: a measurement that reports its own constant."""

    def test_profile_depends_on_the_start_word(self) -> None:
        a = activity_profile((0,), samples=QUICK)
        b = activity_profile((7,), samples=QUICK)
        self.assertNotEqual([r["mean_bits"] for r in a], [r["mean_bits"] for r in b])

    def test_profile_depends_on_the_block(self) -> None:
        rows_a = activity_profile((0,), samples=QUICK // 2, seed=1)
        rows_b = activity_profile((0,), samples=QUICK // 2, seed=2)
        self.assertNotEqual([r["mean_bits"] for r in rows_a], [r["mean_bits"] for r in rows_b])

    def test_block_constant_is_used(self) -> None:
        self.assertEqual(BLOCK_BYTES, 64)


if __name__ == "__main__":
    unittest.main()
