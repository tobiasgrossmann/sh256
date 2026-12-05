"""WP4's second exit criterion: an exact SAT search for low-activity characteristics.

`wp4_activity.py` measures how a difference *typically* spreads: sample random blocks, diff
them, count active words. That answers "what usually happens" and says nothing about the
worst case, which is the case a distinguisher lives in. This module searches for the
minimum: encode two executions of the compression function over one CNF, mark every state
word whose two executions differ, and ask the solver for the cheapest pair it can find.
The answer is an exact bound for the round count it was asked about — not a sample.

Two modelling decisions carry the whole result and both are tested:

- **Two full circuits, no linearisation.** A SHA-256 message-schedule difference is *not*
  the XOR of the input differences, because the schedule sums words with modular addition
  and addition carries. Any model that linearises the schedule is a different function.
  So this builds the function twice and XORs the states.
- **Activity flags are upper bounds, which makes the bound sound.** A flag is implied by
  each of its word's differing bits but never forced true. Minimising the flag count is
  therefore exactly minimising activity: a solver UNSAT at limit k means every pair has
  activity > k, and a solver SAT hands back a pair that `verify()` recomputes with
  `sha256.compress(trace=True)` — the implementation, not this model.

What it does not claim: reach. The clause count is two models' worth, so the round count
this settles exactly is small and `main()` prints where the solver ran out of budget
rather than extrapolating past it. Rounds 1..16 additionally carry **no schedule
constraints at all** — `round_loop` only defines W_16 and above from the message, so a
bound below round 17 is a bound on the round function with free round words. That is
stated in every row, because a reader who misses it reads a much stronger claim than the
one made.

Run:  python3 wp4_diff.py                 exact minimum activity per round, then the budget wall
      python3 wp4_diff.py --quick         fewer rounds, for a smoke check
"""

from __future__ import annotations

import random
import struct
import time

from models.sha256 import IV, compress
from models.sha256_cnf import BITS, Circuit, round_loop

STATE_WORDS = 8
MESSAGE_WORDS = 16
SEED = 20261204


# --------------------------------------------------------------------------- building
def build_differential(rounds: int, *, delta_words: list[int] | None = None,
                       schedule: bool = True) -> dict:
    """Two executions of `compress(IV, block)` for `rounds` rounds, sharing one solver.

    With `delta_words` (16 word XOR-differences) the second execution's message is pinned
    to the first one's plus that difference, so the search space is "which message, given
    this difference". With it omitted both messages are free, and the answer is then
    trivially zero below round 16: the pair may differ only in a word the rounds never
    read. A pinned difference is what makes the question mean something, which is why
    `main()` pins one in every row.

    Returns a dict with the solver, the message variables, and one activity flag per state
    word per round boundary and per round word. A flag is implied by each differing bit of
    its word and forced by nothing else.
    """
    if not 1 <= rounds <= 64:
        raise ValueError(f"rounds must be in 1..64, got {rounds}")
    c = Circuit()
    iv_bits = [[c.const((value >> b) & 1) for b in range(BITS)] for value in IV]

    message = [c.solver.new_vars(BITS) for _ in range(MESSAGE_WORDS)]
    if delta_words is None:
        other = [c.solver.new_vars(BITS) for _ in range(MESSAGE_WORDS)]
    else:
        if len(delta_words) != MESSAGE_WORDS:
            raise ValueError(f"delta_words must have {MESSAGE_WORDS} words")
        # message ^ delta is the same variable seen through a polarity: no gates, and the
        # message-word differences below round 16 become known constants.
        other = [[word[b] if (delta_words[w] >> b) & 1 == 0 else -word[b]
                  for b in range(BITS)] for w, word in enumerate(message)]

    words_a, states_a, _ = round_loop(c, iv_bits, message, rounds, schedule=schedule)
    words_b, states_b, _ = round_loop(c, iv_bits, other, rounds, schedule=schedule)

    state_flags = [_flags_for_round(c, states_a[r], states_b[r]) for r in range(rounds)]
    word_flags = [_active_flag(c, [c.xor(words_a[i][b], words_b[i][b]) for b in range(BITS)])
                  for i in range(rounds)]
    return {
        "solver": c.solver,
        "circuit": c,
        "rounds": rounds,
        "message": message,
        "other": other,
        "delta_words": delta_words,
        "state_flags": state_flags,
        "word_flags": word_flags,
        "schedule": schedule,
    }


def _active_flag(c: Circuit, diff_bits: list[int]) -> int:
    """One variable that is true whenever any of `diff_bits` is true. Never forced true."""
    flag = c.solver.new_var()
    for lit in diff_bits:
        c.solver.add_clause([-lit, flag])
    return flag


def _flags_for_round(c: Circuit, state_a: list[list[int]],
                     state_b: list[list[int]]) -> list[int]:
    return [_active_flag(c, [c.xor(state_a[w][b], state_b[w][b]) for b in range(BITS)])
            for w in range(STATE_WORDS)]


def indicators(model: dict, sets: tuple[str, ...]) -> list[int]:
    """The flag literals being counted. `state` = chaining words, `word` = round words."""
    out: list[int] = []
    if "state" in sets:
        out += [flag for row in model["state_flags"] for flag in row]
    if "word" in sets:
        out += list(model["word_flags"])
    if not out:
        raise ValueError("sets must name at least one of 'state', 'word'")
    return out


# ---------------------------------------------------------------------- cardinality
def add_at_most(solver, lits: list[int], limit: int) -> int:
    """Constrain at most `limit` of `lits` to be true. Returns the number of clauses added.

    Sequential counter (Bailleux-Bouguet style): an auxiliary cell (i, j) means "at least j
    of lits[0..i] are true", the chain runs to column `limit + 1`, and that column is denied
    at the last literal. The trap is the conjunctive antecedent: going from "at least j-1 of
    the prefix" to "at least j" also needs *this* literal, and writing that implication with
    two literals instead of three lets a single true literal chain all the way into the
    denied column. The first draft did exactly that and declared every non-empty assignment
    impossible. `tests/test_wp4_diff.py` checks the encoding against every assignment of
    4..8 literals for every limit, which is what caught it.
    """
    n = len(lits)
    if limit < 0:
        raise ValueError(f"limit must be >= 0, got {limit}")
    before = len(solver.clauses)
    if not lits or limit >= n:
        return 0                       # vacuous: nothing here can exceed the limit
    cell: dict[tuple[int, int], int] = {}

    def at(i: int, j: int) -> int:
        key = (i, j)
        if key not in cell:
            cell[key] = solver.new_var()
        return cell[key]

    for i in range(n):
        solver.add_clause([-lits[i], at(i, 1)])
        if i:
            solver.add_clause([-at(i - 1, 1), at(i, 1)])
        # Column j only exists where j literals can actually fill it; a cell for an
        # impossible count is left out rather than created and denied. A literal feeds
        # only column 1 by itself -- reaching column j needs the prefix to hold j-1
        # already -- so the body of this loop carries two literals in the antecedent.
        for j in range(2, min(i + 1, limit + 1) + 1):
            if j <= i:
                solver.add_clause([-at(i - 1, j), at(i, j)])
            solver.add_clause([-lits[i], -at(i - 1, j - 1), at(i, j)])
    solver.add_clause([-at(n - 1, limit + 1)])
    return len(solver.clauses) - before


# ----------------------------------------------------------------------- the search
class SearchRow:
    """One (rounds, limit) outcome, with the witness verified against `compress`."""

    def __init__(self, rounds: int, sets: tuple[str, ...], limit: int, status: str,
                 clauses: int, seconds: float, conflicts: int,
                 activity: tuple[int, int] | None = None) -> None:
        self.rounds = rounds
        self.sets = sets
        self.limit = limit
        self.status = status
        self.clauses = clauses
        self.seconds = seconds
        self.conflicts = conflicts
        self.activity = activity

    @property
    def total_activity(self) -> int:
        assert self.activity is not None
        return sum(self.activity)


def minimise(rounds: int, *, delta_words: list[int] | None = None,
             sets: tuple[str, ...] = ("state", "word"), schedule: bool = True,
             pins: list[list[int]] | None = None,
             k_stop: int | None = None, max_seconds: float = 60.0,
             verify_witness: bool = True) -> tuple[SearchRow | None, list[SearchRow]]:
    """Lowest activity limit that is still satisfiable, by linear search over the limit.

    Returns (first SAT row, every row tried). A row whose status is "out of budget" is not a
    negative: it means nothing about the instance, and `main()` says so rather than treating
    it as a bound.

    `pins` are extra unit clauses on message bits, applied to every row. They exist so the
    search space can be shrunk to something enumerable — `tests/test_wp4_diff.py` pins all
    but a handful of message bits and checks the answer against brute force. Cost scales with
    the number of rows below the minimum, since each one is an UNSAT proof, so use `bracket()`
    when the minimum is not already known to be small.
    """
    total_flags = (STATE_WORDS + 1) * rounds   # 8 state flags per round, 1 word flag per round
    ceiling = total_flags if k_stop is None else min(k_stop, total_flags)
    rows: list[SearchRow] = []
    for limit in range(0, ceiling + 1):
        model = build_differential(rounds, delta_words=delta_words, schedule=schedule)
        for clause in pins or ():
            model["solver"].add_clause(clause)
        add_at_most(model["solver"], indicators(model, sets), limit)
        start = time.perf_counter()
        model["solver"].solve(max_seconds=max_seconds)
        elapsed = time.perf_counter() - start
        status = model["solver"].stats["status"]
        row = SearchRow(rounds, sets, limit, status, len(model["solver"].clauses), elapsed,
                        model["solver"].stats["conflicts"])
        if status == "SAT":
            row.activity = verify(model, sets) if verify_witness else measured_from_model(model, sets)
        rows.append(row)
        if status == "SAT":
            return row, rows
    return None, rows


class Bracket:
    """What the search proved and what it achieved: the true minimum is in [proven_lo, achieved].

    `exact` means the two met, so the minimum is known. It is the only case in which a bare
    number may be quoted; otherwise the row is a range and the report says so.
    """

    def __init__(self, rounds: int, sets: tuple[str, ...], proven_lo: int,
                 achieved: tuple[int, int] | None, rows: list[SearchRow],
                 samples: int) -> None:
        self.rounds = rounds
        self.sets = sets
        self.proven_lo = proven_lo
        self.achieved = achieved
        self.rows = rows
        self.samples = samples

    @property
    def exact(self) -> bool:
        return self.achieved is not None and self.proven_lo >= sum(self.achieved)

    @property
    def gap(self) -> int:
        """How many activity levels separate what was proven from what was achieved."""
        if self.achieved is None:
            return -1
        return sum(self.achieved) - self.proven_lo


def bracket(rounds: int, *, delta_words: list[int], sets: tuple[str, ...] = ("state", "word"),
            schedule: bool = True, samples: int = 1000, seed: int = SEED,
            scan_seconds: float = 2.0, probe_seconds: float = 30.0) -> Bracket:
    """Bound the minimum activity of a pinned difference, spending the solver where it pays.

    A linear scan upward from limit 0 misallocates its budget: the expensive rows are the UNSAT
    *proofs* below the minimum and there are exactly `minimum` of them, so scanning to a minimum
    of 13 pays thirteen proofs. This instead

    1. samples for an **achieved** value A — random pairs, each recounted by `verify`, so A is a
       measurement and not a model artefact;
    2. proves the cheap low limits upward until a proof stops coming: limit k UNSAT means no pair
       has activity <= k, so that is a floor you can quote;
    3. probes downward from A-1 with the real budget, taking any SAT witness that turns up as a
       new, better A.

    Satisfiability is monotone in the limit — a pair under k is also under k+1 — which is what
    licenses stopping: once a probe runs out of budget at k, every limit below it is harder, so
    the search says "unknown below here" rather than paying for more of the same wall.
    """
    best = profile([rounds], delta_words=delta_words, samples=samples, seed=seed,
                   sets=sets)[rounds]
    rows: list[SearchRow] = []
    proven_lo = 0

    def ask(limit: int, seconds: float) -> str:
        model = build_differential(rounds, delta_words=delta_words, schedule=schedule)
        add_at_most(model["solver"], indicators(model, sets), limit)
        start = time.perf_counter()
        model["solver"].solve(max_seconds=seconds)
        elapsed = time.perf_counter() - start
        status = model["solver"].stats["status"]
        row = SearchRow(rounds, sets, limit, status, len(model["solver"].clauses), elapsed,
                        model["solver"].stats["conflicts"])
        if status == "SAT":
            row.activity = verify(model, sets)
        rows.append(row)
        return status

    for limit in range(0, sum(best) + 1):
        if ask(limit, scan_seconds) != "UNSAT":
            break
        proven_lo = limit + 1
    # A SAT row found while scanning upward is a witness like any other: fold it into the
    # achieved value before probing below it, or the probe phase asks a question the scan
    # has already answered.
    for row in rows:
        if row.status == "SAT" and sum(row.activity) < sum(best):
            best = row.activity

    limit = sum(best) - 1
    while proven_lo <= limit:
        status = ask(limit, probe_seconds)
        if status == "UNSAT":
            proven_lo = limit + 1
            limit -= 1
        elif status == "SAT":
            assert rows[-1].activity is not None
            if sum(rows[-1].activity) < sum(best):
                best = rows[-1].activity
            limit -= 1
        else:
            break
    return Bracket(rounds, sets, proven_lo, best, rows, samples)


def measured_from_model(model: dict, sets: tuple[str, ...]) -> tuple[int, int]:
    """Activity as the CNF's own flags read it — used only when the run skips verification."""
    solver = model["solver"]
    state = sum(1 for row in model["state_flags"] for f in row if solver.is_true(f)) \
        if "state" in sets else 0
    word = sum(1 for f in model["word_flags"] if solver.is_true(f)) if "word" in sets else 0
    return state, word


def verify(model: dict, sets: tuple[str, ...]) -> tuple[int, int]:
    """Recount activity from the implementation, from the two messages the solver found.

    Reads the message words out of the model, packs them into two 64-byte blocks, runs
    `sha256.compress(..., trace=True)` on both and counts the differing words. This is the
    only reason a SAT answer here is a measurement rather than an opinion: if the encoder,
    the flags or the counter were wrong, the recount disagrees and the caller sees it.
    """
    solver = model["solver"]
    rounds = model["rounds"]

    def word_value(bits: list[int]) -> int:
        return sum((1 if solver.is_true(bit) else 0) << b for b, bit in enumerate(bits))

    a_words = [word_value(w) for w in model["message"]]
    b_words = [word_value(w) for w in model["other"]]
    return activity_of(struct.pack(">16I", *a_words), struct.pack(">16I", *b_words),
                       rounds, sets)


def activity_of(block_a: bytes, block_b: bytes, rounds: int,
                sets: tuple[str, ...] = ("state", "word")) -> tuple[int, int]:
    """Differing state words per round boundary, and per round word, from the implementation.

    The round words are expanded with `expand()`, so the differences counted there are the
    real ones -- including the carry effect this model refuses to linearise.
    """
    _, hist_a = compress(IV, block_a, rounds=rounds, trace=True)
    _, hist_b = compress(IV, block_b, rounds=rounds, trace=True)
    state = 0
    if "state" in sets:
        state = sum(1 for r in range(rounds) for w in range(STATE_WORDS)
                    if hist_a[r][w] != hist_b[r][w])
    word = 0
    if "word" in sets:
        expanded_a = expand(block_a, rounds)
        expanded_b = expand(block_b, rounds)
        word = sum(1 for i in range(rounds) if expanded_a[i] != expanded_b[i])
    return state, word


def profile(rounds_list: list[int], *, delta_words: list[int], samples: int = 2000,
            seed: int = SEED,
            sets: tuple[str, ...] = ("state", "word")) -> dict[int, tuple[int, int]]:
    """Best activity found in `samples` random pairs, for every requested round count.

    One full trace per message covers every prefix, so a profile from 1 to 64 rounds costs
    what one measurement does. These are achieved values, never bounds: they say what random
    sampling found for this difference shape. `bracket()` is what turns one into a proof.
    """
    if delta_words is None:
        raise ValueError("profile needs a pinned difference; a free difference samples at zero")
    if samples < 1:
        raise ValueError(f"samples must be >= 1, got {samples}")
    full = max(rounds_list)
    rng = random.Random(seed)
    best: dict[int, tuple[int, int]] = {}
    for _ in range(samples):
        a_words = [rng.getrandbits(32) for _ in range(MESSAGE_WORDS)]
        b_words = [(a ^ d) & 0xFFFFFFFF for a, d in zip(a_words, delta_words)]
        block_a = struct.pack(">16I", *a_words)
        block_b = struct.pack(">16I", *b_words)
        _, hist_a = compress(IV, block_a, rounds=full, trace=True)
        _, hist_b = compress(IV, block_b, rounds=full, trace=True)
        ea, eb = expand(block_a, full), expand(block_b, full)
        state = word = 0
        for r in range(full):
            if "state" in sets:
                state += sum(1 for w in range(STATE_WORDS) if hist_a[r][w] != hist_b[r][w])
            if "word" in sets and ea[r] != eb[r]:
                word += 1
            if r + 1 in rounds_list:
                seen = best.get(r + 1)
                if seen is None or state + word < sum(seen):
                    best[r + 1] = (state, word)
    return best


def expand(block: bytes, rounds: int) -> list[int]:
    words = list(struct.unpack(">16I", block))
    for i in range(16, max(rounds, MESSAGE_WORDS)):
        s0 = _rotr(words[i - 15], 7) ^ _rotr(words[i - 15], 18) ^ (words[i - 15] >> 3)
        s1 = _rotr(words[i - 2], 17) ^ _rotr(words[i - 2], 19) ^ (words[i - 2] >> 10)
        words.append((words[i - 16] + s0 + words[i - 7] + s1) & 0xFFFFFFFF)
    return words[:max(rounds, MESSAGE_WORDS)]


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def single_word_delta(word: int, value: int) -> list[int]:
    """A difference vector with one active message word, the shape WP4 sampled first."""
    delta = [0] * MESSAGE_WORDS
    delta[word] = value & 0xFFFFFFFF
    return delta


# ------------------------------------------------------------------------------- run
SHAPES = [
    ("word 0 = 1", single_word_delta(0, 1)),
    ("word 0 = 2^31", single_word_delta(0, 1 << 31)),
    ("word 15 = 1", single_word_delta(15, 1)),
]


def main(*, quick: bool = False) -> None:
    """Bound the minimum word activity per round, for three pinned input differences.

    Three difference shapes, not one: a pinned difference is the search parameter, the way
    an input difference is the parameter in hand-written cryptanalysis, and a single shape
    says nothing about the rest. The third row is deliberately one the round function cannot
    see at round 1, which is the model's proof that it does not invent activity.

    Two tables, deliberately not merged. The first is a *proof* (a lower bound from UNSAT,
    meeting an achieved value from a verified witness when it can). The second is a
    *measurement* — what random pairs do — and it reaches round 64, where no proof is in
    reach on this machine. Conflating the two is how a sampling result gets quoted as a
    bound.
    """
    rounds_list = [1, 2] if quick else [1, 2, 3, 4]
    samples = 200 if quick else 1000
    # The scan rows are the ones that produce proofs, so they get the budget that is worth
    # something. 2 seconds proved almost nothing: `word 0 = 2^31` at 2 rounds stopped at
    # ">= 1" where `word 0 = 1` reached ">= 5" -- the achieved value is the same, but the
    # UNSAT proof is harder when the difference sits in the sign bit.
    scan_seconds, probe_seconds = (3.0, 10.0) if quick else (10.0, 30.0)

    print("minimum word activity for pinned input differences: a PROVEN lower bound and an")
    print("ACHIEVED value. `exact` means they meet, so the minimum is known. Rounds 1..16")
    print("carry no schedule constraints at all, so a bound there is a bound on the round")
    print("function with free round words.")
    for label, delta in SHAPES:
        print(f"\ndelta: {label}")
        print(" rounds  proven  achieved   exact  clauses    solver_s   last row asked")
        for rounds in rounds_list:
            found = bracket(rounds, delta_words=delta, samples=samples,
                            scan_seconds=scan_seconds, probe_seconds=probe_seconds)
            wall = found.rows[-1]
            achieved = "-" if found.achieved is None else str(sum(found.achieved))
            split = f"{found.achieved[0]}+{found.achieved[1]}" if found.achieved else "-"
            print(f"  {rounds:>6}   >= {found.proven_lo:<3} {achieved:>8} ({split:>4})"
                  f"  {'yes' if found.exact else 'no ':>5}  {wall.clauses:>7}"
                  f"   {sum(r.seconds for r in found.rows):>7.1f}   "
                  f"{wall.limit} [{wall.status}, {wall.conflicts} conflicts]")

    profile_rounds = [1, 2, 4, 8, 16, 32, 64]
    print(f"\nsampling profile — best of {samples} random pairs per shape, total activity.")
    print("Achieved, never a bound: this is what random pairs do, and it is the number that")
    print("tells whether a search has anything rare left to find. Max possible is 9 per round")
    print("(8 state words at the boundary plus the round word).")
    print("  shape            " + "".join(f"{r:>6}" for r in profile_rounds))
    for label, delta in SHAPES:
        prof = profile(profile_rounds, delta_words=delta, samples=samples)
        cells = "".join(f"{sum(prof[r]):>6}" for r in profile_rounds)
        print(f"  {label:<16}{cells}")
    print("  max possible     " + "".join(f"{9 * r:>6}" for r in profile_rounds))


if __name__ == "__main__":
    import sys

    main(quick="--quick" in sys.argv)
