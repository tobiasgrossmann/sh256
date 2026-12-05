"""Bit-blasted CNF for SHA-256's compression function (WP3), stdlib only.

Everything the function does becomes a Tseitin gate whose definition is a set of
clauses, so a search can be handed "find a 64-byte block whose compression output
has j leading zeros" instead of guessing blocks. Rotations and shifts are literal
reordering and cost nothing; a constant bit is a polarity of one shared anchor
variable, not a gate.

Three properties are load-bearing and all three are tested:

- the encoder agrees with `sha256.compress`: at 1..8 rounds by *solving* for a
  preimage of a known digest, and at all 64 rounds by unit propagation alone with a
  fixed block — the whole model, checked against the implementation that reproduces
  block 800000's recorded hash;
- `schedule=True` really derives W_16..W_63 (fix the block, contradict W_16, expect
  UNSAT) while `schedule=False` really leaves the round words free, so the schedule's
  contribution to search difficulty is measurable rather than assumed;
- the PoW bit mapping matches `wp7_steering.pow_value`, i.e. the little-endian integer
  a node compares against the target. Get that backwards and "leading zeros" means
  the other end of the digest — a bug class this repo has already been bitten by once.
  It bit again here, in the first draft: the in-word byte order was mirrored.

Known cost, stated because it colours every number built on this file: additions are
ripple-carry with the operands summed one pair at a time, so a 5-operand sum costs
four 32-bit adders instead of a carry-save tree. Measured rather than estimated: 5.6e3
clauses per round up to round 8, rising to 7.8e3 once the schedule's own adders join in,
so the full 64-round model is 467,037 clauses over 134,244 variables — figures
`TestModelSize` pins. The encoder's size, not SHA-256, is what limits the rounds this
solver can reach; `wp3_solver.py` reports clause counts next to every timing.

Solving a real preimage instance is out of reach for this solver and for every solver
on Earth; what this file delivers is a verified encoder and the measured curve.
"""

from __future__ import annotations

import struct

from models.sat import Solver
from models.sha256 import IV, K

WORDS = 8
BITS = 32
DIGEST_BYTES = WORDS * BITS // 8


def pow_bit_position(bit: int) -> tuple[int, int]:
    """The (word, bit) of the eight big-endian state words carrying bit `bit` of the PoW
    integer, that is the digest read as a little-endian number the way a node compares it.

    Derived by packing `1 << bit` through the same byte order `read_digest` uses, so the
    mapping cannot drift away from the reading code without a test noticing: word 0 is the
    *most significant* word of the digest but holds the *lowest* PoW bytes.
    """
    if not 0 <= bit < DIGEST_BYTES * 8:
        raise ValueError(f"bit must be in 0..{DIGEST_BYTES * 8 - 1}, got {bit}")
    words = struct.unpack(">8I", (1 << bit).to_bytes(DIGEST_BYTES, "little"))
    hits = [(word, value) for word, value in enumerate(words) if value]
    assert len(hits) == 1, hits
    word, value = hits[0]
    return word, value.bit_length() - 1


def word_value(read) -> int:
    """Assemble a word from a per-bit callable, LSB first — the order words use here."""
    return sum((1 if read(i) else 0) << i for i in range(BITS))


class Encoded:
    """A built model plus the handles needed to constrain it and read it back."""

    def __init__(self, solver: Solver, rounds: int, message: list[list[int]],
                 schedule: list[list[int]], digest: list[list[int]],
                 states: list[list[list[int]]] | None = None) -> None:
        self.solver = solver
        self.rounds = rounds
        self.message = message
        self.schedule = schedule
        self.digest = digest
        self.states = states

    # ------------------------------------------------------------ constraints

    def constrain_word(self, word: list[int], value: int) -> None:
        for i in range(BITS):
            self.solver.add_clause([word[i] if (value >> i) & 1 else -word[i]])

    def equal_to_words(self, words: list[list[int]], values: list[int]) -> None:
        for word, value in zip(words, values):
            self.constrain_word(word, value)

    def equal_to_digest(self, digest: bytes) -> None:
        self.equal_to_words(self.digest, list(struct.unpack(">8I", digest)))

    def pow_zero_literals(self, count: int) -> list[int]:
        """The literals that must be false for the top `count` PoW bits to be zero, high bit first."""
        if not 0 <= count <= DIGEST_BYTES * 8:
            raise ValueError(f"count must be in 0..{DIGEST_BYTES * 8}, got {count}")
        return [-self.digest[word][offset]
                for word, offset in (pow_bit_position(bit)
                                     for bit in range(255, 255 - count, -1))]

    def require_leading_zeros(self, count: int) -> None:
        """Force the top `count` bits of the PoW value to zero, as a node reads them.

        PoW bit 255 is bit 7 of the last digest byte, i.e. bit 7 of the final state
        word — not bit 31 of the first word. `tests/test_sha256_cnf.py` pins all 256
        positions by packing them independently of this file.
        """
        for lit in self.pow_zero_literals(count):
            self.solver.add_clause([lit])

    def n_clauses(self) -> int:
        return len(self.solver.clauses)

    # ---------------------------------------------------------------- reading

    def read_word(self, word: list[int]) -> int:
        return word_value(lambda i, w=word: self.solver.is_true(w[i]))

    def read_words(self, words: list[list[int]]) -> list[int]:
        return [self.read_word(w) for w in words]

    def read_digest(self) -> bytes:
        return struct.pack(">8I", *self.read_words(self.digest))


class Circuit:
    """Gate construction. One anchor variable, forced true, stands in for constants."""

    def __init__(self) -> None:
        self.solver = Solver()
        anchor = self.solver.new_var()
        self.solver.add_clause([anchor])
        self._true = anchor

    def const(self, bit: int) -> int:
        return self._true if bit else -self._true

    def xor(self, a: int, b: int) -> int:
        if a == -b:
            return self.const(1)
        r = self.solver.new_var()
        for clause in ([a, b, -r], [a, -b, r], [-a, b, r], [-a, -b, -r]):
            self.solver.add_clause(clause)
        return r

    def xor_many(self, lits: list[int]) -> int:
        acc = self.const(0)
        for lit in lits:
            acc = self.xor(acc, lit)
        return acc

    def and_(self, a: int, b: int) -> int:
        if a == -b:
            return self.const(0)
        r = self.solver.new_var()
        # r <-> a AND b:  r implies both operands, and both operands imply r.
        for clause in ([a, -r], [b, -r], [-a, -b, r]):
            self.solver.add_clause(clause)
        return r

    def or_(self, a: int, b: int) -> int:
        return -self.and_(-a, -b)


def add_words(c: Circuit, x: list[int], y: list[int]) -> list[int]:
    """Ripple-carry adder over literal words of equal length; carry out is discarded."""
    total = []
    carry = c.const(0)
    for i in range(len(x)):
        partial = c.xor(x[i], y[i])
        total.append(c.xor(partial, carry))
        carry = c.or_(c.and_(x[i], y[i]), c.and_(partial, carry))
    return total


def word_add(c: Circuit, operands: list[list[int]]) -> list[int]:
    """Sum of several words, folded pairwise. Modular addition is associative, so this
    matches the reference arithmetic; it just costs one adder per extra operand."""
    total = operands[0]
    for operand in operands[1:]:
        total = add_words(c, total, operand)
    return total


def _shifted(word: list[int], n: int, zero: int) -> list[int]:
    return word[n:] + [zero] * n


def _term(word: list[int], rotation: int, index: int) -> int:
    """The input bit that a rotate-right by `rotation` puts at position `index`."""
    return word[(index + rotation) % len(word)]


def _sigma(c: Circuit, word: list[int], rotations: tuple[int, ...],
           shift: int | None = None) -> list[int]:
    """Sigma0/Sigma1 (rotations only) and the schedule's sigma0/sigma1 (with a shift).

    Every term is the same word seen through a rotation, so the terms of one output
    bit are distinct literals of one word — no gate is ever XORing a bit with itself.
    """
    zero = c.const(0)
    shifted = _shifted(word, shift, zero) if shift is not None else None
    out = []
    for j in range(len(word)):
        parts = [_term(word, r, j) for r in rotations]
        if shifted is not None:
            parts.append(shifted[j])
        out.append(c.xor_many(parts))
    return out


def round_loop(c: Circuit, state: list[list[int]], message: list[list[int]], rounds: int,
               *, schedule: bool = True):
    """The SHA-256 round function as gates, recording the state at every round boundary.

    Returns (words, states, digest). `words` is the 16 message words plus the schedule
    expansion; `states[i]` is the eight chaining words after round i, before the
    feed-forward addition -- the same convention `sha256.compress(trace=True)` uses, so a
    differential witness can be checked against the implementation rather than against this
    file. `build_sha256` is the single-block caller; `wp4_diff.py` runs this twice over one
    circuit and XORs the two states.
    """

    # The round function reads W_0..W_{rounds-1}; the schedule defines words 16 and up.
    words: list[list[int]] = list(message)
    while len(words) < max(rounds, 16):
        i = len(words)
        if not schedule:
            words.append(c.solver.new_vars(BITS))
            continue
        s0 = _sigma(c, words[i - 15], (7, 18), shift=3)
        s1 = _sigma(c, words[i - 2], (17, 19), shift=10)
        words.append(word_add(c, [words[i - 16], s0, words[i - 7], s1]))

    a, b, cc, d, e, f, g, h = (list(word) for word in state)
    states: list[list[list[int]]] = []
    for i in range(rounds):
        big_sigma1 = _sigma(c, e, (6, 11, 25))
        ch = [c.xor(c.and_(e[j], f[j]), c.and_(-e[j], g[j])) for j in range(BITS)]
        k = [c.const((K[i] >> bit) & 1) for bit in range(BITS)]
        t1 = word_add(c, [h, big_sigma1, ch, k, words[i]])
        big_sigma0 = _sigma(c, a, (2, 13, 22))
        maj = [c.xor(c.and_(a[j], b[j]), c.xor(c.and_(a[j], cc[j]), c.and_(b[j], cc[j])))
               for j in range(BITS)]
        t2 = word_add(c, [big_sigma0, maj])

        h, g, f = g, f, e
        e = word_add(c, [d, t1])
        d = cc
        cc = b
        b = a
        a = word_add(c, [t1, t2])
        states.append([a, b, cc, d, e, f, g, h])

    digest = [word_add(c, [state[i], word])
              for i, word in enumerate((a, b, cc, d, e, f, g, h))]
    return words, states, digest

def build_sha256(rounds: int = 64, *, state: list[int] | None = None,
                 block: bytes | None = None, schedule: bool = True) -> Encoded:
    """Encode `sha256.compress(state, block)` for `rounds` rounds.

    With `block=None` the 16 message words are solver variables — that is the search
    space. With `block` given they are constants. `schedule=False` makes every round
    word from W_16 on an independent free word: a deliberately weaker function, and the
    control that says whether the schedule is what blocks the search.
    """
    if not 1 <= rounds <= 64:
        raise ValueError(f"rounds must be in 1..64, got {rounds}")
    if state is None:
        state = list(IV)
    if len(state) != WORDS:
        raise ValueError(f"state must have {WORDS} words, got {len(state)}")
    if block is not None and len(block) != 64:
        raise ValueError(f"block must be 64 bytes, got {len(block)}")

    c = Circuit()
    consts = [[c.const((value >> b) & 1) for b in range(BITS)] for value in state]

    message: list[list[int]] = []
    for w in range(16):
        if block is None:
            message.append(c.solver.new_vars(BITS))
        else:
            value = struct.unpack(">I", block[4 * w:4 * w + 4])[0]
            message.append([c.const((value >> b) & 1) for b in range(BITS)])

    words, states, digest = round_loop(c, consts, message, rounds, schedule=schedule)
    return Encoded(c.solver, rounds, message, words, digest, states)

