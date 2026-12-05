"""Does the bit-blasted model actually compute SHA-256?

Every number in `wp3_solver.py` is a statement about SHA-256 only if this file says so,
so the checks here are built to fail loudly rather than plausibly:

- gates and adders are compared with Python arithmetic on random and worst-case inputs;
- reduced-round models are *solved* for a known digest and the answer is re-checked with
  `sha256.compress`, which trusts neither the solver nor the encoder;
- the full 64-round model is checked by unit propagation with a fixed block, so the
  encoder is validated at depths no search in this repo reaches;
- the schedule and the PoW bit mapping get their own controls, because both are places
  where a wrong model still produces answers — just answers about a different function.
"""

from __future__ import annotations

import random
import struct
import unittest

from models.sat import UNASSIGNED, Solver
from models.sha256 import IV, compress, state_to_bytes
from models.sha256_cnf import BITS, Circuit, add_words, build_sha256, word_add
from models.wp7_steering import leading_zeros, pow_value

MASK = (1 << BITS) - 1


def rotr(x: int, n: int) -> int:
    """Reference rotation, written here on purpose: agreement with the module under test
    has to be an independent fact, not one implementation agreeing with itself."""
    return ((x >> n) | (x << (BITS - n))) & MASK


def read_word(literals: list[int], val: list[int]) -> int:
    """Read a literal word out of a propagated assignment, LSB first."""
    return sum(
        (1 if val[abs(lit)] == (1 if lit > 0 else -1) else 0) << i
        for i, lit in enumerate(literals)
    )


class TestGates(unittest.TestCase):
    """XOR, AND, OR and the adders against Python arithmetic."""

    def test_xor_and_or_on_all_input_pairs(self):
        for a in (0, 1):
            for b in (0, 1):
                c = Circuit()
                x, y = c.solver.new_vars(2)
                r_xor, r_and, r_or = c.xor(x, y), c.and_(x, y), c.or_(x, y)
                c.solver.add_clause([x if a else -x])
                c.solver.add_clause([y if b else -y])
                val = c.solver.propagate_only()
                self.assertIsNotNone(val, f"gate circuit {a},{b} did not settle")
                bit = lambda lit: val[abs(lit)] == (1 if lit > 0 else -1)
                self.assertEqual(bit(r_xor), a ^ b, f"xor {a} {b}")
                self.assertEqual(bit(r_and), a & b, f"and {a} {b}")
                self.assertEqual(bit(r_or), a | b, f"or {a} {b}")

    def test_xor_cancelles_a_literal_against_its_negation(self):
        c = Circuit()
        x = c.solver.new_var()
        r = c.xor(x, -x)
        val = c.solver.propagate_only()
        self.assertIsNotNone(val)
        self.assertTrue(val[abs(r)] == 1, "x XOR NOT x is constant true")

    def test_add_words_matches_python(self):
        rng = random.Random(7)
        for trial in range(24):
            # trial 0 is the carry-chain worst case: 0xFFFF... + 0xFFFF...
            x = MASK if trial == 0 else rng.getrandbits(BITS)
            y = MASK if trial == 0 else rng.getrandbits(BITS)
            c = Circuit()
            out = add_words(
                c,
                [c.const((x >> i) & 1) for i in range(BITS)],
                [c.const((y >> i) & 1) for i in range(BITS)],
            )
            val = c.solver.propagate_only()
            self.assertIsNotNone(val, f"adder circuit {x:#x} {y:#x} did not settle")
            self.assertEqual(read_word(out, val), (x + y) & MASK, f"add {x:#x} {y:#x}")

    def test_word_add_is_the_modular_sum_of_its_operands(self):
        rng = random.Random(11)
        for n_operands in (2, 3, 4, 5):
            values = [rng.getrandbits(BITS) for _ in range(n_operands)]
            c = Circuit()
            words = [[c.const((v >> i) & 1) for i in range(BITS)] for v in values]
            out = word_add(c, words)
            val = c.solver.propagate_only()
            self.assertIsNotNone(val, f"{n_operands}-operand adder did not settle")
            self.assertEqual(read_word(out, val), sum(values) & MASK, f"word_add {n_operands}")

    def test_adding_zeroes_returns_the_operand(self):
        # Catches an off-by-one carry seed, which otherwise only shows at bit 31.
        x = random.Random(13).getrandbits(BITS)
        c = Circuit()
        zero = [c.const(0) for _ in range(BITS)]
        out = word_add(c, [[c.const((x >> i) & 1) for i in range(BITS)], zero, zero])
        val = c.solver.propagate_only()
        self.assertEqual(read_word(out, val), x)


class TestEncoderAgreement(unittest.TestCase):
    """Solve a known digest at reduced rounds, then check the answer with sha256.compress."""

    def test_solves_known_digests_for_1_to_8_rounds(self):
        rng = random.Random(20261203)
        for rounds in range(1, 9):
            state = [rng.getrandbits(32) for _ in range(8)]
            block = struct.pack(">16I", *(rng.getrandbits(32) for _ in range(16)))
            expected = compress(state, block, rounds=rounds)

            enc = build_sha256(rounds, state=state)
            enc.equal_to_digest(state_to_bytes(expected))
            model = enc.solver.solve()
            self.assertIsNotNone(model, f"rounds={rounds}: no preimage found")

            found = enc.read_words(enc.message)
            self.assertNotEqual(
                found, list(struct.unpack(">16I", block)),
                "the solver returned the block I already knew, so this proves nothing",
            )
            self.assertEqual(
                compress(state, struct.pack(">16I", *found), rounds=rounds), expected,
                f"rounds={rounds}: encoder and sha256.compress disagree",
            )

    def test_fixed_block_agrees_at_every_round_count(self):
        """No search at all: a model with a fixed block and fixed state must propagate to
        the real digest, including at 64 rounds where no solve in this repo is possible."""
        rng = random.Random(99)
        for rounds in (1, 2, 7, 16, 31, 64):
            state = tuple(rng.getrandbits(32) for _ in range(8))
            block = struct.pack(">16I", *(rng.getrandbits(32) for _ in range(16)))
            expected = compress(state, block, rounds=rounds)

            enc = build_sha256(rounds, state=list(state), block=block)
            val = enc.solver.propagate_only()
            self.assertIsNotNone(val, f"rounds={rounds}: a constant model contradicted itself")
            self.assertEqual(enc.read_digest(), state_to_bytes(expected),
                             f"rounds={rounds}: model output != compress output")

    def test_digest_includes_the_feedforward_addition(self):
        # Drop the final state+word addition and the model computes the chaining variable
        # instead of the compression function; a random state makes that visible.
        state = tuple([0x01020304] * 8)
        block = b"\x00" * 64
        enc = build_sha256(4, state=list(state), block=block)
        self.assertIsNotNone(enc.solver.propagate_only())
        digest = enc.read_digest()
        self.assertEqual(digest, state_to_bytes(compress(state, block, rounds=4)))
        self.assertNotEqual(digest, b"\x00" * 32)

    def test_rejects_bad_arguments(self):
        for kwargs in ({"rounds": 0}, {"rounds": 65},
                       {"state": [1, 2, 3]}, {"block": b"\x00" * 63}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                build_sha256(**kwargs)
        enc = build_sha256(2)
        for count in (-1, 257):
            with self.assertRaises(ValueError, msg=str(count)):
                enc.require_leading_zeros(count)


class TestScheduleControl(unittest.TestCase):
    """schedule=True must derive the round words; schedule=False must leave them free.

    If both modes behaved alike, the schedule-off control in `wp3_solver.py` would be
    measuring nothing and its numbers would be meaningless. Rounds have to exceed 16 for
    the schedule to exist at all: the round function only reads W_0..W_{rounds-1}.
    """

    BLOCK = struct.pack(">16I", *range(16))

    def test_w16_is_derived_from_the_block(self):
        w = list(struct.unpack(">16I", self.BLOCK))
        s0 = rotr(w[1], 7) ^ rotr(w[1], 18) ^ (w[1] >> 3)
        s1 = rotr(w[14], 17) ^ rotr(w[14], 19) ^ (w[14] >> 10)
        w16 = (w[0] + s0 + w[9] + s1) & MASK

        enc = build_sha256(17, block=self.BLOCK)
        self.assertIsNotNone(enc.solver.propagate_only())
        self.assertEqual(enc.read_word(enc.schedule[16]), w16,
                         "the encoded schedule does not match the FIPS 180-4 recurrence")

    def test_contradicting_a_derived_round_word_is_unsat(self):
        enc = build_sha256(20, block=self.BLOCK)
        self.assertIsNotNone(enc.solver.propagate_only())
        value = enc.read_word(enc.schedule[16])
        for i in (0, 7, 31):
            probe = build_sha256(20, block=self.BLOCK)
            bit = probe.schedule[16][i]
            probe.solver.add_clause([bit if not ((value >> i) & 1) else -bit])
            self.assertIsNone(
                probe.solver.solve(),
                f"W16 bit {i} was not pinned by the schedule: contradiction accepted",
            )

    def test_schedule_off_leaves_later_words_unassigned_at_every_depth(self):
        """Structure: with schedule=False the later round words are never implied — checked
        at 64 rounds, where propagation is cheap and a real search is not."""
        loose = build_sha256(64, block=self.BLOCK, schedule=False)
        self.assertIsNotNone(loose.solver.propagate_only())
        for index in (16, 31, 63):
            self.assertEqual(
                loose.solver._value(loose.schedule[index][3]), UNASSIGNED,
                f"W{index} bit 3 was pinned even with the schedule off",
            )

    def test_schedule_on_determines_every_word_from_the_block(self):
        tight = build_sha256(64, block=self.BLOCK)
        val = tight.solver.propagate_only()
        self.assertIsNotNone(val)
        for index in (16, 31, 63):
            for bit in tight.schedule[index]:
                self.assertNotEqual(tight.solver._value(bit), UNASSIGNED,
                                    f"W{index} was left open although the schedule is on")

    def test_a_free_round_word_takes_either_polarity(self):
        """Satisfiability, at a depth where solving is affordable: a free word really can
        take either value, so the control is a weaker function and not a broken model."""
        for rounds in (17, 18):
            for want in (0, 1):
                probe = build_sha256(rounds, block=self.BLOCK, schedule=False)
                bit = probe.schedule[16][3]
                probe.solver.add_clause([bit if want else -bit])
                self.assertIsNotNone(
                    probe.solver.solve(), f"rounds={rounds}: free W16 bit 3 refused {want}"
                )


class TestPowBitMapping(unittest.TestCase):
    """The literal a leading zero forces must be the bit the node compares."""

    def test_all_256_positions_match_a_little_endian_read(self):
        state = tuple(IV)
        block = struct.pack(">16I", *range(16))
        enc = build_sha256(8, state=list(state), block=block)
        self.assertIsNotNone(enc.solver.propagate_only())

        digest = enc.read_digest()
        self.assertEqual(digest, state_to_bytes(compress(state, block, rounds=8)))
        value = pow_value(digest)

        literals = enc.pow_zero_literals(256)
        self.assertEqual(len(literals), 256)
        self.assertEqual(len({abs(lit) for lit in literals}), 256,
                         "two PoW bits landed on the same digest literal")
        for offset, lit in enumerate(literals):
            bit = 255 - offset
            self.assertLess(lit, 0, "a forced-zero literal must be negative")
            self.assertEqual(
                int(enc.solver.is_true(-lit)), (value >> bit) & 1,
                f"PoW bit {bit} is mapped to the wrong digest bit",
            )

    def test_top_bit_is_the_top_bit_of_the_low_byte_of_the_last_word(self):
        enc = build_sha256(1)
        self.assertEqual(enc.pow_zero_literals(1)[0], -enc.digest[7][7])

    def test_reduced_round_mining_instances_only_exist_from_round_4(self):
        """Why `wp3_solver.py` starts its mining rows at round 4, measured.

        PoW bit 255 is bit 7 of digest byte 31, the low byte of the last word. At rounds
        1-3 that byte is the same constant for every block — the message has not yet
        reached word 7 — so "force one leading zero" is provably impossible there, and an
        UNSAT verdict at rounds 1-3 is a fact about SHA-256, not a solver failure. From
        round 4 the byte varies with the block, and a leading zero is findable.
        """
        blocks = [
            struct.pack(">16I", *(random.Random(seed).getrandbits(32) for _ in range(16)))
            for seed in (1, 2, 3, 4)
        ]
        for rounds in (1, 2, 3):
            top_byte = set()
            for block in blocks:
                enc = build_sha256(rounds, block=block)
                self.assertIsNotNone(enc.solver.propagate_only())
                top_byte.add(enc.read_digest()[31])
            self.assertEqual(len(top_byte), 1,
                             f"rounds={rounds}: byte 31 already depends on the block")
            probe = build_sha256(rounds)
            probe.require_leading_zeros(1)
            self.assertIsNone(
                probe.solver.solve(),
                f"rounds={rounds}: a leading zero was found although bit 255 is a constant 1",
            )

        for rounds in (4, 5):
            top_byte = set()
            for block in blocks:
                enc = build_sha256(rounds, block=block)
                self.assertIsNotNone(enc.solver.propagate_only())
                top_byte.add(enc.read_digest()[31])
            self.assertGreater(len(top_byte), 1,
                               f"rounds={rounds}: byte 31 is still a constant, so this depth "
                               "cannot be mined and the row below is not evidence of anything")
            enc = build_sha256(rounds)
            enc.require_leading_zeros(4)
            model = enc.solver.solve()
            self.assertIsNotNone(model, f"rounds={rounds}: no block with 4 leading zeros")
            block = struct.pack(">16I", *enc.read_words(enc.message))
            self.assertGreaterEqual(
                leading_zeros(state_to_bytes(compress(list(IV), block, rounds=rounds))), 4
            )

    def test_require_leading_zeros_forces_a_real_leading_zero(self):
        """End to end: search for a block with j leading zeros, verify with wp7_steering."""
        rng = random.Random(31)
        state = [rng.getrandbits(32) for _ in range(8)]
        for rounds, zeros in ((4, 2), (4, 4), (6, 5)):
            enc = build_sha256(rounds, state=state)
            enc.require_leading_zeros(zeros)
            model = enc.solver.solve()
            self.assertIsNotNone(model, f"rounds={rounds} zeros={zeros}: not solved")
            block = struct.pack(">16I", *enc.read_words(enc.message))
            got = leading_zeros(state_to_bytes(compress(state, block, rounds=rounds)))
            self.assertGreaterEqual(
                got, zeros,
                f"rounds={rounds} zeros={zeros}: forced {zeros} bits, got {got} leading ones",
            )


class TestModelSize(unittest.TestCase):
    """Size is the constraint this encoder lives under, so the clause figures the
    docstring quotes are measured here rather than asserted in prose."""

    def test_round_cost_is_about_5600_clauses(self):
        # Rounds 1..8 only: past 16 the schedule's own adders join in and the marginal
        # cost rises to ~7.8e3 per round.
        small, big = build_sha256(1), build_sha256(8)
        per_round = (big.n_clauses() - small.n_clauses()) / 7
        self.assertGreater(per_round, 5000)
        self.assertLess(per_round, 6100)

    def test_the_full_64_round_model_is_half_a_million_clauses(self):
        enc = build_sha256(64)
        # Exact, because the module docstring quotes these two figures as measurements;
        # if the encoder grows, the docstring has to follow in the same commit.
        self.assertEqual((enc.n_clauses(), enc.solver.nvars), (467_037, 134_244))
        # A PoW constraint is only unit clauses on digest literals it already has.
        enc.require_leading_zeros(8)
        self.assertEqual(enc.n_clauses(), 467_037 + 8)
        self.assertGreater(enc.solver.nvars, 100_000)

    def test_constant_bits_are_anchor_polarities_not_gates(self):
        block = struct.pack(">16I", *range(16))
        enc = build_sha256(2, block=block)
        self.assertEqual(enc.solver.clauses[0], [1], "the anchor variable is var 1")
        for word in enc.message:
            for lit in word:
                self.assertEqual(abs(lit), 1, "a constant bit should be the anchor")
        # A free block pays for 512 variables instead, and cannot be cheaper.
        self.assertGreaterEqual(build_sha256(2).solver.nvars - enc.solver.nvars, 16 * BITS)


if __name__ == "__main__":
    unittest.main()
