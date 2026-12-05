"""Tests for `wp4_diff`: the cardinality encoding, the two-circuit model, the recount.

The module's whole output is a claim of the form "no pair with activity <= k exists for
this round count", so the tests are written as instrument checks rather than as feature
checks. Three of them are ground truths I derived on paper before running anything:

- at one round, with message word 0 differing by 1, the state difference is exactly two
  words (only `a` and `e` read the round word; the other six are copies of the IV, which
  is identical in both executions), and the difference cannot cancel because adding the
  same `t2` to two different `t1` values keeps them different;
- a difference in message word 15 at one round is invisible, so its activity is exactly
  zero -- the model must not invent activity it was not given;
- the model's flags are implied by differing bits and forced by nothing else, so a pinned
  pair has to read exactly what `sha256.compress` says about it.

Everything else is a cross-check against an independently written reference: the
cardinality encoding against exhaustive enumeration, the bound against random sampling
(one sampled pair below the bound would disprove it), and the schedule linearity question
against real blocks. The strongest of them is `TestRestrictedDomainMatchesBruteForce`:
pin all but 16 message bits and the question is no longer "over all 2**512 pairs" but "over
these 65,536", which `compress` can walk one by one, so the solver's minimum is checked
against the truth rather than against another estimate. `TestBracket` checks the bookkeeping
of the instrument `python3 wp4_diff.py` actually reports from.

The exact minimisations in `TestMinimiseIsSound` and `TestRestrictedDomainMatchesBruteForce`
spend their time on UNSAT *proofs*, so their cost is the number of levels below the minimum,
not the size of the circuit: `minimise` is called with a row cap everywhere, because every
level above the proven floor is a search rather than a proof and costs its whole budget for no
answer. Measured for the whole module: 121 s with every test running.
"""

from __future__ import annotations

import random
import struct
import unittest

from models.sha256 import IV, compress
from models.sat import Solver
from models import wp4_diff as wp4

MASK32 = 0xFFFFFFFF
MESSAGE_WORDS = 16
SEED = 20261204


def pin_word(solver: Solver, bits: list[int], value: int) -> None:
    for i, bit in enumerate(bits):
        solver.add_clause([bit if (value >> i) & 1 else -bit])


def pin_message(solver: Solver, message: list[list[int]], block: bytes) -> None:
    for word, value in enumerate(struct.unpack(">16I", block)):
        pin_word(solver, message[word], value)


def schedule(words: list[int], rounds: int) -> list[int]:
    """An independent copy of the message schedule, for checking `wp4_diff.expand`."""
    out = list(words)
    while len(out) < max(rounds, 16):
        i = len(out)
        s0 = (rotr(out[i - 15], 7) ^ rotr(out[i - 15], 18) ^ (out[i - 15] >> 3)) & MASK32
        s1 = (rotr(out[i - 2], 17) ^ rotr(out[i - 2], 19) ^ (out[i - 2] >> 10)) & MASK32
        out.append((out[i - 16] + s0 + out[i - 7] + s1) & MASK32)
    return out[:max(rounds, 16)]


def rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def reference_activity(block_a: bytes, block_b: bytes, rounds: int) -> tuple[int, int]:
    """Differing state words and differing round words, counted only from `compress`."""
    _, hist_a = compress(IV, block_a, rounds=rounds, trace=True)
    _, hist_b = compress(IV, block_b, rounds=rounds, trace=True)
    state = sum(1 for r in range(rounds) for w in range(8) if hist_a[r][w] != hist_b[r][w])
    wa = schedule(list(struct.unpack(">16I", block_a)), rounds)
    wb = schedule(list(struct.unpack(">16I", block_b)), rounds)
    word = sum(1 for i in range(rounds) if wa[i] != wb[i])
    return state, word


def random_pair(rng: random.Random, delta: list[int]) -> tuple[bytes, bytes]:
    words = [rng.getrandbits(32) for _ in range(16)]
    other = [(w ^ d) & MASK32 for w, d in zip(words, delta)]
    return (struct.pack(">16I", *words), struct.pack(">16I", *other))


def restrict(model: dict, fixed: list[int], free_words: int,
             free_bits: int) -> tuple[list[list[int]], list[tuple[int, int]]]:
    """Unit clauses pinning every message bit but the low `free_bits` of words < free_words.

    `minimise` takes these as `pins`, which is how the search space gets shrunk to something
    the enumeration below can walk. The pinned bits are taken from `fixed`, so the solver and
    the enumeration answer a question about exactly the same 2**(free_words*free_bits) pairs.
    """
    pins: list[list[int]] = []
    free: list[tuple[int, int]] = []
    for word in range(MESSAGE_WORDS):
        for bit in range(32):
            lit = model["message"][word][bit]
            if word < free_words and bit < free_bits:
                free.append((word, bit))
            else:
                pins.append([lit if (fixed[word] >> bit) & 1 else -lit])
    return pins, free


def restricted_pair(fixed: list[int], value: int, free_words: int, free_bits: int,
                    delta: list[int]) -> tuple[bytes, bytes]:
    """The pair `value` selects out of the restricted domain: the free bits are `value`."""
    mask = (1 << free_bits) - 1
    words = list(fixed)
    for word in range(free_words):
        words[word] = (words[word] & ~mask) | ((value >> (word * free_bits)) & mask)
    other = [(w ^ d) & MASK32 for w, d in zip(words, delta)]
    return struct.pack(">16I", *words), struct.pack(">16I", *other)


def enumerate_minimum(fixed: list[int], free_words: int, free_bits: int, delta: list[int],
                      rounds: int) -> tuple[int, int]:
    """The true minimum activity over the restricted domain, by walking all of it."""
    best: tuple[int, int] | None = None
    for value in range(1 << (free_words * free_bits)):
        block_a, block_b = restricted_pair(fixed, value, free_words, free_bits, delta)
        activity = reference_activity(block_a, block_b, rounds)
        if best is None or sum(activity) < sum(best):
            best = activity
    assert best is not None
    return best


class TestCardinalityEncoding(unittest.TestCase):
    """`add_at_most` against every assignment, for several sizes and every limit."""

    def test_agrees_with_enumeration_for_every_limit(self) -> None:
        for n in (4, 5, 6, 7, 8):
            for limit in range(0, n):
                mismatches: list[tuple[int, str]] = []
                for bits in range(1 << n):
                    solver = Solver()
                    lits = solver.new_vars(n)
                    added = wp4.add_at_most(solver, lits, limit)
                    for i, lit in enumerate(lits):
                        solver.add_clause([lit if (bits >> i) & 1 else -lit])
                    model = solver.solve(max_seconds=10.0)
                    status = solver.stats["status"]
                    satisfiable = bin(bits).count("1") <= limit
                    if satisfiable:
                        if status != "SAT":
                            mismatches.append((bits, f"expected SAT, got {status}"))
                    elif status != "UNSAT":
                        mismatches.append((bits, f"expected UNSAT, got {status}"))
                self.assertEqual(
                    mismatches, [],
                    f"n={n} limit={limit}: {mismatches[:4]} "
                    f"({added} clauses)")

    def test_zero_limit_denies_every_literal(self) -> None:
        # Rebuilt per literal: pin one true, the rest free, and the model must refuse.
        for i in range(5):
            solver2 = Solver()
            v = solver2.new_vars(5)
            wp4.add_at_most(solver2, v, 0)
            solver2.add_clause([v[i]])
            solver2.solve(max_seconds=10.0)
            self.assertEqual(solver2.stats["status"], "UNSAT",
                             f"literal {i} escaped a limit of zero")

    def test_limits_outside_the_literals(self) -> None:
        solver = Solver()
        lits = solver.new_vars(4)
        with self.assertRaises(ValueError):
            wp4.add_at_most(solver, lits, -1)
        # A limit at or above the number of literals cannot bite, so it must not bite:
        # minimise asks its last question with exactly that limit.
        self.assertEqual(wp4.add_at_most(solver, lits, 4), 0)
        self.assertEqual(wp4.add_at_most(solver, lits, 9), 0)


class TestDifferentialModel(unittest.TestCase):
    """The two executions really are the compression function, tied by the pinned delta."""

    def test_delta_actually_pins_the_second_message(self) -> None:
        model = wp4.build_differential(2, delta_words=wp4.single_word_delta(0, 1))
        rng = random.Random(SEED)
        pin_message(model["solver"], model["message"],
                    struct.pack(">16I", *[rng.getrandbits(32) for _ in range(16)]))
        # message word 0 bit 0 is forced by the delta; denying it must contradict.
        model["solver"].add_clause([-model["other"][0][0]])
        model["solver"].solve(max_seconds=20.0)
        self.assertEqual(model["solver"].stats["status"], "UNSAT")

    def test_flags_read_what_compress_says(self) -> None:
        for rounds in (1, 2, 3, 4):
            rng = random.Random(SEED + rounds)
            words = [rng.getrandbits(32) for _ in range(16)]
            delta = [0] * 16
            delta[0] = 1
            # The reference pair has to be the pair the model encodes: B is A plus *this*
            # difference, not A with every word flipped. Drafting it as `w ^ 1` over every
            # word made the reference see two differing round words where the model, correctly,
            # sees one -- a test bug, caught because the recount and the reference disagreed.
            other = [(w ^ d) & MASK32 for w, d in zip(words, delta)]
            block_a = struct.pack(">16I", *words)
            block_b = struct.pack(">16I", *other)
            model = wp4.build_differential(rounds, delta_words=delta)
            pin_message(model["solver"], model["message"], block_a)
            model["solver"].solve(max_seconds=60.0)
            self.assertEqual(model["solver"].stats["status"], "SAT",
                             f"rounds={rounds}: a real pair must not be contradictory")
            model_counts = wp4.measured_from_model(model, ("state", "word"))
            recount = wp4.verify(model, ("state", "word"))
            reference = reference_activity(block_a, block_b, rounds)
            self.assertEqual(recount, reference, f"rounds={rounds}")
            self.assertLessEqual(model_counts[0] + model_counts[1],
                                 reference[0] + reference[1],
                                 f"rounds={rounds}: flags should not overshoot")

    def test_one_round_with_word_zero_differing_is_exactly_two_state_words(self) -> None:
        """Derived before running: only a and e read the round word, and they always differ.

        The other six words of the round-1 state are copies of the IV, which is the same in
        both executions, so state activity is 2 for *every* pair, and no cancellation can
        lower it: t1 differs by exactly the message difference, and adding an identical t2
        (or d) to two different values keeps them different. Counting the round word as well
        makes the minimum 3, and the three UNSAT rows below it are the proof of that.
        """
        best, rows = wp4.minimise(1, delta_words=wp4.single_word_delta(0, 1),
                                  max_seconds=30.0)
        self.assertIsNotNone(best)
        assert best is not None
        self.assertEqual(best.activity, (2, 1))
        self.assertEqual([row.status for row in rows],
                         ["UNSAT", "UNSAT", "UNSAT", "SAT"])
        self.assertEqual([row.limit for row in rows], [0, 1, 2, 3])

    def test_a_difference_the_rounds_cannot_read_is_counted_zero(self) -> None:
        """Word 15 first enters the computation at round 16; at one round it is invisible."""
        best, rows = wp4.minimise(1, delta_words=wp4.single_word_delta(15, 1),
                                  max_seconds=30.0)
        self.assertIsNotNone(best)
        assert best is not None
        self.assertEqual(best.activity, (0, 0),
                         "the model invented activity it was never given")

    def test_rejects_bad_inputs(self) -> None:
        for rounds in (0, 65):
            with self.assertRaises(ValueError):
                wp4.build_differential(rounds)
        with self.assertRaises(ValueError):
            wp4.build_differential(1, delta_words=[0] * 15)
        model = wp4.build_differential(1)
        with self.assertRaises(ValueError):
            wp4.indicators(model, ())

    def test_expand_matches_an_independent_schedule(self) -> None:
        rng = random.Random(SEED)
        for rounds in (1, 16, 20, 64):
            block = bytes(rng.getrandbits(8) for _ in range(64))
            self.assertEqual(
                wp4.expand(block, rounds),
                schedule(list(struct.unpack(">16I", block)), rounds),
                f"rounds={rounds}")

    def test_schedule_differences_do_not_linearise(self) -> None:
        """The reason the model is two circuits rather than one linearised copy.

        The schedule sums four words with modular addition, so the difference of W_16 is
        not the XOR of the operand differences. Measured on random pairs: if this ever held
        often, `build_differential` would be the wrong model and this test would say so.
        """
        rng = random.Random(SEED)
        differs = 0
        trials = 200
        for _ in range(trials):
            words = [rng.getrandbits(32) for _ in range(16)]
            other = [(w ^ rng.getrandbits(32)) & MASK32 for w in words]
            wa, wb = schedule(words, 17), schedule(other, 17)
            real = wa[16] ^ wb[16]
            # What a linearised model would predict: XOR the operand differences through
            # the (XOR-linear) sigma functions. The sums in between are where it breaks.
            def sig0(x: int) -> int:
                return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)

            def sig1(x: int) -> int:
                return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)

            linear = ((wa[0] ^ wb[0]) ^ sig0(wa[1]) ^ sig0(wb[1])
                      ^ (wa[7] ^ wb[7]) ^ sig1(wa[14]) ^ sig1(wb[14]))
            if real != linear:
                differs += 1
        self.assertGreater(differs, trials * 0.9,
                           "the schedule looked linear; the model would be wrong")


class TestBracket(unittest.TestCase):
    """`bracket` is the instrument `python3 wp4_diff.py` reports from, so its bookkeeping gets
    checked too: the achieved value, the proven floor, and the exactness claim that turns the
    two into a minimum."""

    def test_one_round_settles_its_own_minimum(self) -> None:
        found = wp4.bracket(1, delta_words=wp4.single_word_delta(0, 1), samples=50,
                            scan_seconds=5.0, probe_seconds=5.0)
        self.assertEqual(found.achieved, (2, 1))
        # Exactly 3, not merely >= 3: a UNSAT row at 3 would contradict the witness, and a
        # floor below it would mean the scan gave up on a level it had budget for.
        self.assertEqual(found.proven_lo, 3)
        self.assertTrue(found.exact)
        self.assertEqual(found.gap, 0)

    def test_an_invisible_difference_is_its_own_proved_minimum(self) -> None:
        """Word 15 at two rounds: nothing to prove and a witness at zero, so `exact` is honest."""
        found = wp4.bracket(2, delta_words=wp4.single_word_delta(15, 1), samples=20,
                            scan_seconds=5.0, probe_seconds=5.0)
        self.assertEqual(found.achieved, (0, 0))
        self.assertEqual(found.proven_lo, 0)
        self.assertTrue(found.exact)
        self.assertEqual([(row.limit, row.status) for row in found.rows], [(0, "SAT")])

    def test_profile_refuses_an_unpinned_or_empty_sample(self) -> None:
        with self.assertRaises(ValueError):
            wp4.profile([1], delta_words=None)
        with self.assertRaises(ValueError):
            wp4.profile([1], delta_words=wp4.single_word_delta(0, 1), samples=0)


class TestRestrictedDomainMatchesBruteForce(unittest.TestCase):
    """The strongest cheap soundness test the module can have: shrink the pair space until
    enumeration is possible, then demand that the solver's answer equals the enumeration's.

    `pins` fix all but a few message bits, so the question is no longer "over all 2**512 pairs"
    but "over these 65,536" -- small enough that `reference_activity` can walk every one of them
    through `sha256.compress`. The solver still sees the real encoder, the real flags and the
    real cardinality counter, so a mismatch localises to the instrument rather than to the
    domain reduction. Agreement at three round counts and at two bit positions (bit 0 and the
    sign bit, which propagate differently through the modular additions) is what makes the
    ">= proven" rows in `python3 wp4_diff.py` worth quoting.
    """

    def fixed_words(self, rounds: int) -> list[int]:
        rng = random.Random(SEED + rounds)
        return [rng.getrandbits(32) for _ in range(MESSAGE_WORDS)]

    def assert_solver_meets_enumeration(self, rounds: int, delta: list[int],
                                        free_words: int, free_bits: int) -> None:
        fixed = self.fixed_words(rounds)
        pins, _ = restrict(wp4.build_differential(rounds, delta_words=delta),
                           fixed, free_words, free_bits)
        enumerated = enumerate_minimum(fixed, free_words, free_bits, delta, rounds)
        best, rows = wp4.minimise(rounds, delta_words=delta, pins=pins, max_seconds=120.0)
        self.assertIsNotNone(
            best, f"rounds={rounds}: no witness at all, rows "
                  f"{[(r.limit, r.status) for r in rows]}")
        assert best is not None
        self.assertEqual(
            best.activity, enumerated,
            f"rounds={rounds}: solver {best.activity} at limit {best.limit}, enumeration "
            f"{enumerated} over {1 << (free_words * free_bits)} pairs")
        # Not just "the answer is right": every level below it was refuted, so the proof
        # reached the true minimum instead of stopping short. A row that is neither UNSAT
        # nor the expected SAT is either an unproven level or a spurious witness.
        expected = ["UNSAT"] * sum(enumerated) + ["SAT"]
        self.assertEqual([row.status for row in rows], expected,
                         f"rounds={rounds}: rows {[(r.limit, r.status) for r in rows]}, "
                         f"enumerated minimum {sum(enumerated)}")

    def test_one_round_over_2_to_16_pairs(self) -> None:
        self.assert_solver_meets_enumeration(1, wp4.single_word_delta(0, 1), 4, 4)

    def test_two_rounds_over_2_to_16_pairs(self) -> None:
        self.assert_solver_meets_enumeration(2, wp4.single_word_delta(0, 1), 4, 4)

    def test_two_rounds_sign_bit_difference_over_2_to_16_pairs(self) -> None:
        # The shape `bracket` proves least about: with bit 31 the modular additions carry
        # differently and the UNSAT proofs are harder, so check it against enumeration too.
        self.assert_solver_meets_enumeration(2, wp4.single_word_delta(0, 1 << 31), 4, 4)

    def test_three_rounds_over_2_to_9_pairs(self) -> None:
        # Three rounds, 512 enumerated pairs, 29 s. Not gated: this is the cross-check whose
        # failure would invalidate every bound the report prints, and a check that only runs
        # when someone remembers an environment variable is a check that does not run.
        self.assert_solver_meets_enumeration(3, wp4.single_word_delta(0, 1 << 31), 3, 3)

    def test_the_pins_apply_to_the_bits_they_claim(self) -> None:
        """`pins` are literal indices taken from one build and replayed into another.

        That only means something if `build_differential` numbers variables the same way every
        time. If it ever stopped doing that, every restricted-domain result above would silently
        be a search over a different -- still well-formed, just not the one enumerated -- pair
        set, and the equality tests would be checking an accident.
        """
        delta = wp4.single_word_delta(0, 1)
        fixed = self.fixed_words(2)
        free_words, free_bits = 4, 4
        pins, _ = restrict(wp4.build_differential(2, delta_words=delta),
                           fixed, free_words, free_bits)
        probe = wp4.build_differential(2, delta_words=delta)
        for clause in pins:
            probe["solver"].add_clause(clause)
        probe["solver"].solve(max_seconds=60.0)
        self.assertEqual(probe["solver"].stats["status"], "SAT",
                         "a second build refuses pins taken from a first one")
        wrong = []
        for word in range(MESSAGE_WORDS):
            for bit in range(32):
                if word < free_words and bit < free_bits:
                    continue
                lit = probe["message"][word][bit]
                if probe["solver"].is_true(lit) != bool((fixed[word] >> bit) & 1):
                    wrong.append((word, bit))
        self.assertEqual(wrong, [], f"{len(wrong)} pinned bits read elsewhere: {wrong[:6]}")


class TestMinimiseIsSound(unittest.TestCase):
    """No bound is quoted unless these hold: a witness respects its limit and sampling
    never lands below the claimed minimum."""

    def test_one_round_witness_is_the_minimum_it_claims(self) -> None:
        """A SAT row's recount is at or below its limit, and the leading UNSAT rows are the bound.

        The first draft asserted that the recount equals the limit. That is only true when
        every cheaper limit was actually refuted: at three rounds the scan hits "out of
        budget" long before the minimum, so the witness it eventually returns is a witness,
        not a minimum -- measured 13 while only 7 was proven. The equality is asserted on the
        branch where the proofs support it, which is the one-round case.

        Rounds 2 and 3 were dropped from this loop, not weakened away. A row above the proven
        floor is a SAT search, and on the unrestricted model those are unreachable: at two
        rounds limit 6 (one below the true minimum 7) burned its whole 30 s without an answer,
        so scanning upward for the first SAT row spends 60 s per level for as many as 57
        levels. The same assertions at those rounds belong to a domain where a SAT row is
        reachable, which is what `TestRestrictedDomainMatchesBruteForce` does by enumeration.
        """
        best, rows = wp4.minimise(1, delta_words=wp4.single_word_delta(0, 1), max_seconds=60.0)
        self.assertIsNotNone(best, f"nothing settled, statuses {[r.status for r in rows]}")
        assert best is not None
        for row in rows:
            if row.status == "SAT":
                self.assertLessEqual(sum(row.activity), row.limit, "recount above its limit")
        proven = 0
        for row in rows:
            if row.status != "UNSAT":
                break
            proven = row.limit + 1
        self.assertGreaterEqual(sum(best.activity), proven, "witness below the proven bound")
        if proven == best.limit:
            self.assertEqual(sum(best.activity), best.limit)

    def test_random_pairs_never_beat_the_proven_bound(self) -> None:
        """The cheapest falsifier: one sampled pair at or below a refuted limit disproves the proof.

        Compared against `proven`, the count the leading UNSAT rows actually support, not
        against the solver's witness -- a witness is an achieved value and sampling is
        allowed to match it. Measured against the witness this test would fail for a *good*
        reason (sampling is as good as the solver), which is a measurement for
        `wp4_diff.py`'s profile table, not a suite failure.

        `k_stop` caps the number of rows, and it caps cost only: `proven` is read from the rows
        that actually resolved, so a ceiling that is too high just costs a row and one too low
        only lowers the bar the samples are checked against. Without it the scan walks up to the
        sampled minimum, and every level above the proven floor is a row that spends its whole
        budget without answering: rounds 1-4 scan limits 0..3, 0..7, 0..13 and 0..21, which is
        48 rows, and with a 60 s row budget that is 48 minutes of timeouts for answers this
        test never reads. Measured: the uncapped version, with its companion test, had still
        not finished after 36 minutes and was stopped. Capped, the two tests this class adds cost
        68 s together (the module's 92.0 s run minus the 23.8 s it took with both skipped) --
        that is the difference between `python3 wp4_diff.py`'s scan rows resolving in seconds
        below the floor and every level above it being a search.
        """
        delta = wp4.single_word_delta(0, 1)
        for rounds in (1, 2, 3, 4):
            _, rows = wp4.minimise(rounds, delta_words=delta, k_stop=2 * rounds + 1,
                                   max_seconds=20.0)
            proven = 0
            for row in rows:
                if row.status != "UNSAT":
                    break
                proven = row.limit + 1
            self.assertGreater(proven, 0, f"rounds={rounds}: nothing proven "
                                          f"{[(r.limit, r.status) for r in rows]}")
            rng = random.Random(SEED * rounds)
            lowest = None
            for _ in range(300):
                block_a, block_b = random_pair(rng, delta)
                state, word = reference_activity(block_a, block_b, rounds)
                lowest = min(lowest if lowest is not None else state + word, state + word)
            self.assertGreaterEqual(
                lowest, proven,
                f"rounds={rounds}: sampling reached {lowest}, below the proven bound {proven} "
                f"(statuses {[(r.limit, r.status) for r in rows]})")


class TestFreeMessageModelIsVacuous(unittest.TestCase):
    """Documented rather than left as a trap: with both messages free the pair may
    differ only in a word the rounds never read, so the minimum is trivially zero."""

    def test_unpinned_difference_gives_zero_below_round_16(self) -> None:
        for rounds in (1, 2):
            best, _ = wp4.minimise(rounds, sets=("state",), max_seconds=60.0)
            self.assertIsNotNone(best)
            assert best is not None
            self.assertEqual(best.total_activity, 0)


if __name__ == "__main__":
    unittest.main()
