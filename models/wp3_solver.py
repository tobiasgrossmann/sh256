"""WP3 — hand a *mining instance* to a search, instead of guessing nonces.

Everything before this file scanned for a predictor of the PoW condition and found
none (WP7, WP8). This file asks the other question: can a search engine find a
below-target header faster than a miner's lottery? The instance is exactly the
mining objective, bit-blasted by `sha256_cnf.py`:

    find 16 message words such that compress(state, block, rounds=R)
    has at least j leading zeros when read a node reads a block hash

Three things, never collapsed into one label, come out of every search:

- **SAT** — a block was found, and it is re-verified with `sha256.compress`;
- **UNSAT** — the search completed and proved that no such block exists at that
  depth. Below round 4 this is the answer for every instance asking for a leading
  zero, because the byte holding PoW bit 255 is a block-independent constant there
  (measured in the reachability section below, pinned in `tests/test_sha256_cnf.py`);
- **out of budget** — the search stopped on a conflict or clock cap. This says
  nothing about SHA-256 and is never printed as a difficulty result.

Search and brute force are priced in the same currency, compressions-equivalent:
the solver's wall clock divided by the measured cost of one compression in this same
Python implementation. `--self-test` plants instances with known answers so a solver
failure cannot be mistaken for a cryptanalytic result.

    python3 wp3_solver.py [--quick] [--self-test] [--verify] [--mine] [--escalate]
"""

from __future__ import annotations

import math
import os
import random
import statistics
import struct
import sys
import time

from models.sha256 import IV, compress, state_to_bytes
from models.sha256_cnf import build_sha256
from models.wp7_steering import leading_zeros

SEED = 20261203
UNASSIGNED = 0

# Below this depth the PoW word never sees the message, so the mining grid starts here.
FIRST_MINABLE_ROUNDS = 4
# Word 3 of the last block: where a Bitcoin header keeps its nonce.
NONCE_WORD = 3
# A round count where even the nonce word can move the PoW condition.
FIRST_NONCE_ROUNDS = NONCE_WORD + FIRST_MINABLE_ROUNDS


def _words_block(rng: random.Random) -> bytes:
    return struct.pack(">16I", *(rng.getrandbits(32) for _ in range(16)))


def _state(rng: random.Random) -> list[int]:
    return [rng.getrandbits(32) for _ in range(8)]


def _compress_seconds(rounds: int, samples: int = 4000) -> float:
    """Wall clock per compression at this round count, in the implementation used here."""
    rng = random.Random(SEED)
    state = _state(rng)
    blocks = [_words_block(rng) for _ in range(64)]
    start = time.perf_counter()
    done = 0
    while done < samples:
        for block in blocks:
            compress(state, block, rounds=rounds)
        done += len(blocks)
    return (time.perf_counter() - start) / done


def pow_word_dependency(rounds: int, samples: int = 8) -> list[int]:
    """Which message words can move the byte holding PoW bit 255, measured.

    The compression register is a shift register with four rounds of delay: word w
    cannot reach the last chaining word before round w+4, and the schedule only joins
    in past round 16. This decides what a miner may even vary — the nonce sits in word
    3, so below round 7 no nonce on earth changes the PoW condition.
    """
    rng = random.Random(SEED)
    state = _state(rng)
    base = [rng.getrandbits(32) for _ in range(16)]
    reach = []
    for word in range(16):
        seen = set()
        for _ in range(samples):
            words = list(base)
            words[word] = rng.getrandbits(32)
            block = struct.pack(">16I", *words)
            seen.add(state_to_bytes(compress(state, block, rounds=rounds))[31])
        if len(seen) > 1:
            reach.append(word)
    return reach


def reachability(samples: int = 4) -> list[dict]:
    """Does the byte carrying PoW bit 255 depend on the block yet, at this depth?

    The mining predicate lives in one byte: bit 255 of the little-endian PoW value is
    bit 7 of digest byte 31, the low byte of the last chaining word. Word 7 only picks
    up message bits from round 4 on, so at rounds 1-3 that byte is the same constant
    for every block, and "force a leading zero" has no answer there for any block.
    """
    rows = []
    for rounds in (1, 2, 3, 4, 5, 7, 8):
        seen = set()
        for i in range(samples):
            block = _words_block(random.Random(SEED + i))
            enc = build_sha256(rounds, block=block)
            if enc.solver.propagate_only() is None:
                raise AssertionError(f"rounds={rounds}: a constant model contradicted itself")
            seen.add(enc.read_digest()[31])
        rows.append({"rounds": rounds, "const": len(seen) == 1,
                     "values": sorted(seen),
                     "words_reaching_pow": pow_word_dependency(rounds)})
    return rows


def verify_encoder(rounds: int, seed: int = SEED) -> dict:
    """Solve for a block that compresses to a known digest, then check it independently.

    The check does not trust the solver or the encoder: it runs `sha256.compress` on
    the block the solver returned and compares against the digest the solver was given.
    """
    rng = random.Random(seed + rounds)
    state = _state(rng)
    block = _words_block(rng)
    digest = compress(state, block, rounds=rounds)

    start = time.perf_counter()
    enc = build_sha256(rounds, state=state)
    enc.equal_to_digest(state_to_bytes(digest))
    model = enc.solver.solve()
    seconds = time.perf_counter() - start

    found = enc.read_words(enc.message)
    solved_digest = compress(state, struct.pack(">16I", *found), rounds=rounds)
    return {
        "rounds": rounds,
        "solved": model is not None,
        "verified": solved_digest == digest,
        "seconds": seconds,
        "vars": enc.solver.nvars,
        "clauses": enc.n_clauses(),
        "conflicts": enc.solver.stats["conflicts"],
    }


def brute_force_zeros(rounds: int, zeros: int, *, seed: int = SEED,
                      cap: int = 1 << 17, trials: int | None = None) -> dict:
    """What a lottery actually costs at this depth: nonces tried until `zeros` leading zeros.

    Only the nonce varies, exactly as a miner's does: word 3 of the block, the position
    Bitcoin's header keeps it in. Several independent trials, because a single run of a
    geometric distribution is dominated by luck — one early hit would print a ratio that
    says "guessing wins", which is a seed artifact and not a measurement.

    Mean and median are reported apart because at shallow round counts they are far apart:
    the nonce reaches the PoW byte only in the last rounds, so wins arrive in clusters and
    a minority of headers take thousands of nonces. `lottery_shape` measures that layout.

    If word 3 cannot reach the PoW byte at this round count the loop is pointless rather
    than slow, and that is reported instead of an attempt count.
    """
    if NONCE_WORD not in pow_word_dependency(rounds):
        return {"rounds": rounds, "zeros": zeros, "inert": True, "trials": 0,
                "attempts": [], "mean": None, "median": None, "worst": None,
                "seconds": 0.0, "capped": 0}

    # Enough trials to average, without letting the total exceed ~2^13 compressions.
    if trials is None:
        trials = max(1, min(8, 8192 >> zeros))
    attempts, seconds, capped = [], 0.0, 0
    for trial in range(trials):
        rng = random.Random(seed + 977 * trial)
        state = _state(rng)
        base = _words_block(rng)
        prefix, suffix = base[: 4 * NONCE_WORD], base[4 * NONCE_WORD + 4:]
        start = time.perf_counter()
        n = 0
        while n < cap:
            block = prefix + struct.pack(">I", n) + suffix
            if leading_zeros(state_to_bytes(compress(state, block, rounds=rounds))) >= zeros:
                break
            n += 1
        seconds += time.perf_counter() - start
        if n >= cap:
            capped += 1
        attempts.append(n + 1)
    return {
        "rounds": rounds,
        "zeros": zeros,
        "inert": False,
        "trials": trials,
        "attempts": attempts,
        "mean": sum(attempts) / len(attempts),
        "median": statistics.median(attempts),
        "worst": max(attempts),
        "seconds": seconds,
        "capped": capped,
    }


def _period(wins: list[bool], max_period: int) -> int | None:
    """The smallest T with wins[n] == wins[n+T] across the whole window, if any T fits.

    Only asked when the window holds both wins and losses; a win vector that is all one
    value is "periodic" at every T, which would be a meaningless answer.
    """
    if not any(wins) or all(wins):
        return None
    limit = len(wins) - 1
    for t in range(1, min(max_period, limit) + 1):
        if all(a == b for a, b in zip(wins, wins[t:])):
            return t
    return None


def memoryless_shape(window: int, p: float) -> dict:
    """What an independent draw at rate p shows in a window this many nonces wide.

    A losing run of length g has probability (1-p)^g and a window contains about
    `window * p` of them, so the longest run a fair lottery typically shows is the g where
    that product reaches 1 — using ln 2 instead of 1 turns that into the median of the
    maximum. The first win is the median of a geometric draw: half the windows have one by
    ln 2 / p. `lottery_shape` prints measured runs against these, because a gap of 1,200
    dead nonces is clustering at j=3 and unremarkable at j=8.
    """
    if not 0.0 < p < 1.0:
        raise ValueError(f"p must be a rate strictly inside (0, 1), got {p!r}")
    runs = window * p
    return {"gap_expected": math.log(runs / math.log(2.0)) / -math.log1p(-p),
            "first_expected": math.log(2.0) / p}


def lottery_shape(rounds: int, zeros: int, *, states: int = 12, window: int = 1 << 13,
                  period_limit: int = 1024, seed: int = SEED) -> dict:
    """How the winning nonces are laid out along the nonce axis at this depth.

    A mean trial count is only a description of the lottery if the draws are independent.
    They are not at every depth. The nonce word moves the PoW byte only from round
    `FIRST_NONCE_ROUNDS`, and in that round it moves it so little that the whole win
    pattern repeats with a fixed period: the wait for a win then has no tail, and "random"
    is the wrong word for it. One round later the repetition is gone but the wins still
    bunch over scales of a thousand nonces; only three rounds after the byte first starts
    to move are these numbers where an independent draw puts them. A miner sits at one
    place in that layout, so the layout is measured rather than assumed.

    `density` is the share of winning nonces in the window, against 2^-zeros.
    `adjacent` is P(the next nonce wins | this nonce wins), from `adjacent_pairs` out of
    `wins` — at deep j that pair count is single digits and the ratio is noise.
    `gap_median`/`gap_worst` are the per-state longest runs of losing nonces and
    `first_median`/`first_worst` where a state's first win appears (None when not one of
    the sampled headers wins inside the window), read against `memoryless_shape`.
    `gap_set` counts the distinct distances between consecutive wins over all sampled
    headers, and `period` is the smallest T for which the whole win pattern repeats every
    T nonces — the same answer for every sampled header, or None if no T up to
    `period_limit` does. A repeating pattern is a lattice rather than a lottery: the
    predicate is then a function of the nonce modulo T, and while the nonce has not
    diffused into the PoW byte beyond a trivial amount, that is what it is.
    """
    densities, adjacent, gaps, firsts, periods = [], [], [], [], []
    distances: set[int] = set()
    wins_total, pairs_total = 0, 0
    start = time.perf_counter()
    for s in range(states):
        rng = random.Random(seed + 977 * s)
        state = _state(rng)
        base = _words_block(rng)
        prefix, suffix = base[: 4 * NONCE_WORD], base[4 * NONCE_WORD + 4:]
        wins = [leading_zeros(state_to_bytes(compress(state, prefix + struct.pack(">I", n) + suffix,
                                                      rounds=rounds))) >= zeros
                for n in range(window)]
        hits = sum(wins)
        densities.append(hits / window)
        positions = [n for n, w in enumerate(wins) if w]
        distances.update(b - a for a, b in zip(positions, positions[1:]))
        pairs = sum(1 for a, b in zip(wins, wins[1:]) if a and b)
        adjacent.append(pairs / hits if hits else 0.0)
        wins_total += hits
        pairs_total += pairs
        firsts.append(positions[0] + 1 if positions else None)
        longest, run = 0, 0
        for w in wins:
            run = run + 1 if not w else 0
            longest = max(longest, run)
        gaps.append(longest)
        periods.append(_period(wins, period_limit))
    found = [f for f in firsts if f is not None]
    gap_median = statistics.median(gaps)
    first_median = statistics.median(found) if found else None
    null = memoryless_shape(window, 2.0 ** -zeros)
    return {
        "rounds": rounds,
        "zeros": zeros,
        "states": states,
        "window": window,
        "density": sum(densities) / states,
        "density_min": min(densities),
        "density_max": max(densities),
        "adjacent": sum(adjacent) / states,
        "adjacent_pairs": pairs_total,
        "wins": wins_total,
        "gap_median": gap_median,
        "gap_worst": max(gaps),
        "gap_expected": null["gap_expected"],
        "gap_ratio": gap_median / null["gap_expected"],
        "gap_set": len(distances),
        "period": periods[0] if len(set(periods)) == 1 else None,
        "period_limit": period_limit,
        "first_median": first_median,
        "first_worst": max(found) if found else None,
        "first_expected": null["first_expected"],
        "first_ratio": None if first_median is None else first_median / null["first_expected"],
        "seconds": time.perf_counter() - start,
    }


def _dash(count) -> str:
    """A count of None means no win fell inside the window at all, not a zero."""
    return "     -" if count is None else f"{count:,.0f}"


def search_zeros(rounds: int, zeros: int, *, schedule: bool = True,
                 seed: int = SEED,
                 max_conflicts: int | None = None,
                 max_seconds: float | None = None) -> dict:
    """The mining instance, handed to the solver: find a block with `zeros` leading zeros."""
    rng = random.Random(seed)
    state = _state(rng)

    start = time.perf_counter()
    enc = build_sha256(rounds, state=state, schedule=schedule)
    enc.require_leading_zeros(zeros)
    built = time.perf_counter() - start

    model = enc.solver.solve(max_conflicts=max_conflicts, max_seconds=max_seconds)
    seconds = time.perf_counter() - start - built
    verdict = enc.solver.stats["status"]

    open_bits = sum(
        1 for word in enc.message for lit in word
        if enc.solver._value(lit) == UNASSIGNED
    )
    got = None
    verified = None
    if verdict == "SAT":
        block = struct.pack(">16I", *enc.read_words(enc.message))
        got = leading_zeros(state_to_bytes(compress(state, block, rounds=rounds)))
        verified = got >= zeros
    return {
        "rounds": rounds,
        "zeros": zeros,
        "schedule": schedule,
        "verdict": verdict,
        "solved": model is not None,
        "verified": verified,
        "leading_zeros": got,
        "open_message_bits": open_bits,
        "seconds": seconds,
        "build_seconds": built,
        "vars": enc.solver.nvars,
        "clauses": enc.n_clauses(),
        "conflicts": enc.solver.stats["conflicts"],
        "decisions": enc.solver.stats["decisions"],
    }


def _row(r: dict, per_comp: dict) -> str:
    label = f"{r['rounds']:2d} rounds, {r['zeros']:2d} zeros"
    if r["verdict"] != "SAT":
        why = ("proved UNSAT" if r["verdict"] == "UNSAT"
               else f"out of budget after {r['conflicts']:,} conflicts, {r['seconds']:.1f}s")
        return f"    {label}: {why}   ({r['clauses']:,} clauses)"
    equivalent = r["seconds"] / per_comp[r["rounds"]]
    return (
        f"    {label}: search {equivalent:>12,.0f} equivalents in {r['seconds']:6.2f}s   "
        f"{r['conflicts']:>4,} conflicts {r['decisions']:>5,} decisions   "
        f"found {r['leading_zeros']:2d} zeros  verified={r['verified']}   "
        f"({r['clauses']:,} clauses, build {r['build_seconds']:.2f}s)"
    )


def self_test() -> None:
    """Plant instances with known answers, so a solver failure cannot read as a result.

    Every "UNSAT" or "out of budget" printed elsewhere is only meaningful if the solver
    is known to answer correctly on instances whose answer is planted here: satisfiable
    by construction, and unsatisfiable by an argument that does not need a solver.
    """
    print("=== instrument check: planted instances with known answers ===")

    rng = random.Random(SEED)
    state = _state(rng)
    block = _words_block(rng)
    for rounds in (4, 6, 8):
        digest = compress(state, block, rounds=rounds)
        enc = build_sha256(rounds, state=state)
        enc.equal_to_digest(state_to_bytes(digest))
        model = enc.solver.solve()
        print(f"  satisfiable by construction: {rounds:2d} rounds, digest of a block I "
              f"planted -> {enc.solver.stats['status']}, model={'yes' if model else 'no'}"
              f"{'  FAIL' if model is None else ''}")

    # UNSAT without a solver: at rounds 1-3 PoW bit 255 is a constant 1, so forcing it
    # to 0 contradicts arithmetic, and a leading zero is out of reach for every block.
    for rounds in (1, 2, 3):
        enc = build_sha256(rounds)
        enc.require_leading_zeros(1)
        enc.solver.solve()
        status = enc.solver.stats["status"]
        print(f"  unsatisfiable by arithmetic: {rounds:2d} rounds, 1 leading zero "
              f"-> {status}{'  FAIL' if status != 'UNSAT' else ''}")

    # A capped search must report that it gave up rather than claim a proof.
    # A capped search must report that it gave up rather than claim a proof. Capped on
    # both counters: at 64 rounds this solver reaches 50 conflicts only after minutes,
    # and a self-test that hangs is not a self-test.
    enc = build_sha256(64)
    enc.require_leading_zeros(8)
    enc.solver.solve(max_conflicts=50, max_seconds=10.0)
    print(f"  a search cut short must not claim a proof: 64 rounds, capped at 50 conflicts "
          f"or 10s -> {enc.solver.stats['status']}"
          f"{'  FAIL' if enc.solver.stats['status'] != 'out of budget' else ''}")
    print("  If any line above reads FAIL, stop: every verdict elsewhere in this file")
    print("  depends on the solver distinguishing these three cases correctly.")


def main() -> None:
    argv = sys.argv
    quick = "--quick" in argv
    only = [a for a in ("--verify", "--mine", "--escalate", "--self-test") if a in argv]

    print(f"rig: python {sys.version.split()[0]}, pid {os.getpid()}, "
          f"rounds-limited SHA-256 via sha256_cnf.py\n")

    if "--self-test" in argv:
        self_test()
        return

    print("=== compression cost, this implementation (the currency for everything below) ===")
    per_comp = {}
    for rounds in (4, 8, 16, 32, 64):
        seconds = _compress_seconds(rounds, 2000 if quick else 6000)
        per_comp[rounds] = seconds
        print(f"  {rounds:2d} rounds   {seconds * 1e6:9.2f} us/compression   "
              f"{1 / seconds:11,.0f} compressions/s")

    print("\n=== reachability: which depth, and which message word, can carry a PoW zero ===")
    for row in reachability():
        values = ", ".join(f"0x{v:02x}" for v in row["values"])
        words = ", ".join(f"W{w}" for w in row["words_reaching_pow"]) or "none"
        print(f"  {row['rounds']:2d} rounds   byte holding PoW bit 255: "
              f"{'constant ' if row['const'] else ''}{values:<34} moved by {words}")
    print(f"  -> the register is four rounds late: word W only reaches the PoW byte from")
    print(f"     round {FIRST_MINABLE_ROUNDS}+w. Below round {FIRST_MINABLE_ROUNDS} the byte is a constant for every block, so every")
    print(f"     instance asking for a leading zero there is UNSAT for arithmetic reasons,")
    print(f"     not solver reasons. And the nonce (W{NONCE_WORD}) cannot move the PoW condition before")
    print(f"     round {FIRST_NONCE_ROUNDS}: no nonce on earth changes anything below that depth.")

    if not only or "--verify" in only:
        print("\n=== encoder verification: solve for a known digest, check with sha256.compress ===")
        prev = None
        for rounds in (1, 2, 3, 4, 5, 6, 7, 8):
            r = verify_encoder(rounds)
            growth = "" if prev is None or prev == 0 else f"   x{r['seconds'] / prev:6.1f}"
            prev = r["seconds"]
            print(f"  {rounds:2d} rounds  solved={r['solved']}  verified={r['verified']}  "
                  f"{r['seconds']:8.3f}s{growth}   vars {r['vars']:,}  clauses {r['clauses']:,}  "
                  f"conflicts {r['conflicts']:,}")
            if not r["verified"]:
                print("  STOP: the encoder is wrong at this round count; no later number means anything.")
                return

    budget = {"max_seconds": 8.0 if quick else 20.0}
    round_grid, zeros_grid = ((7, 8), (6, 10)) if quick else ((7, 8, 12, 16), (8, 12, 16))

    def priced(rounds: int) -> float:
        if rounds not in per_comp:
            per_comp[rounds] = _compress_seconds(rounds, 2000 if quick else 6000)
        return per_comp[rounds]

    if not only or "--mine" in only:
        print("\n=== the mining instance: search vs guess, in compressions-equivalent ===")
        print("The guess side varies only the nonce: 32 message bits, as a miner does.")
        print("The search side is handed all 512 message bits free, which is strictly more")
        print("freedom than mining gives. The comparison is generous to search on purpose:")
        print("if it still loses with that head start, it loses in mining too.")
        print("The guess row is measured, not cited: `mean` is what the ratios divide by, and")
        print("`median` is printed next to it because below the mixing depth the two part")
        print("company — see the layout check after the grid.")
        for rounds in round_grid:
            priced(rounds)
            print(f"  {rounds} rounds")
            for zeros in zeros_grid:
                guess = brute_force_zeros(rounds, zeros, cap=1 << 17)
                search = search_zeros(rounds, zeros, **budget)
                if guess["inert"]:
                    guess_line = (f"    guess: impossible at this depth — the nonce word does not "
                                  f"reach the PoW byte before round {FIRST_NONCE_ROUNDS}")
                else:
                    guess_line = (f"    guess  median {guess['median']:>7,.0f}  "
                                  f"mean {guess['mean']:>9,.0f}  worst {guess['worst']:>8,.0f} nonces"
                                  f"   over {guess['trials']} trials in {guess['seconds']:6.2f}s"
                                  + (f"  ({guess['capped']} trial(s) hit the {1 << 17:,} cap, "
                                     "so the mean is a lower bound)" if guess["capped"] else ""))
                    if search["verdict"] == "SAT":
                        equivalent = search["seconds"] / per_comp[rounds]
                        if equivalent:
                            guess_line += (f"   ratio guess/search "
                                           f"{guess['mean'] / equivalent:8.3f}")
                    else:
                        guess_line += "   (no search verdict to compare against)"
                print(guess_line)
                print(_row(search, per_comp))
                if search["verdict"] == "SAT" and not search["verified"]:
                    print("  STOP: the solver returned a block that does not meet the "
                          "constraint it was given; the encoder or the solver is wrong.")
                    return

        print("\n=== the layout of the guess: is the nonce lottery memoryless here? ===")
        print("`adjacent` is P(the next nonce wins | this nonce wins), which is 2^-j for an")
        print("independent draw. `longest losing run` and `first win` are compared with what")
        print("a fair draw of the same density shows in the same window. The window is sized")
        print("to hold at least 64 wins per header, so the counts behind the ratios are real.")
        layout_zeros = min(zeros_grid)
        layout_window = min(64 << layout_zeros, 1 << 15)
        for rounds in sorted({FIRST_NONCE_ROUNDS, 8, round_grid[-1]}):
            shape = lottery_shape(rounds, layout_zeros, states=8 if quick else 12,
                                  window=layout_window)
            lattice = (f"the win pattern repeats every {shape['period']:,} nonces, a lattice"
                       if shape["period"] is not None
                       else f"{shape['gap_set']:,} distinct win spacings and no period "
                            f"below {shape['period_limit']:,}")
            print(f"  {rounds:2d} rounds, j={layout_zeros}, window {shape['window']:,}: "
                  f"density {shape['density']:.5f} against {2.0 ** -layout_zeros:.5f} "
                  f"(per-header {shape['density_min']:.5f}-{shape['density_max']:.5f})")
            print(f"        adjacent {shape['adjacent']:.5f} from {shape['adjacent_pairs']} "
                  f"neighbouring win pairs out of {shape['wins']:,} wins | "
                  f"longest losing run median {_dash(shape['gap_median'])} = "
                  f"{shape['gap_ratio']:.2f}x the fair {_dash(shape['gap_expected'])}, "
                  f"worst {_dash(shape['gap_worst'])} | "
                  f"first win median {_dash(shape['first_median'])} vs "
                  f"{_dash(shape['first_expected'])} fair | win spacings: {lattice} "
                  f"[{shape['seconds']:.1f}s]")
        print("  Below the mixing depth the predicate is not a lottery at all: the wins sit on")
        print("  a lattice (one fixed spacing, so the wait has no tail) or clump into clusters")
        print("  far longer than a fair draw produces, which is why the mean cost in the grid")
        print("  above overstates a typical header and understates a bad one. It is a diffusion")
        print("  effect, not a bias: the density is 2^-j at every depth where the nonce reaches")
        print("  the PoW byte. WP9 sees the same thing from the other side — its rows at 8")
        print("  rounds are uneven because a 2,048-nonce window there is shorter than the")
        print("  clusters, so it measures one cluster instead of a rate")
        print("  (`wp9_header_fairness.py`).")

        print("\n=== control: same instances with the message schedule removed ===")
        print("Free round words make the function weaker, so a shortcut here would be a")
        print("shortcut on the schedule, not on SHA-256. It is printed to show which part")
        print("of the model the search is actually paying for.")
        for rounds in sorted({round_grid[-1], 16}):
            for zeros in ((6,) if quick else (8, 12)):
                free = search_zeros(rounds, zeros, schedule=False, **budget)
                print("  " + _row(free, per_comp).replace(
                    f"{rounds:2d} rounds, {zeros:2d} zeros",
                    f"{rounds:2d} rounds, {zeros:2d} zeros, free round words"))

    if not only or "--escalate" in only:
        print("\n=== escalation: how the instance grows, and where this solver stops ===")
        zeros = 6 if quick else 8
        here = 5.0 if quick else 30.0
        print(f"Same instance shape ({zeros} leading PoW zeros), only the round count changes. "
              f"Each row gets {here:g}s, not the mining grid's {budget['max_seconds']:g}s, so one "
              f"depth can be SAT here and out of budget there; the two tables are not contradictory, "
              f"they are two budgets.")
        for rounds in ((4, 8, 16, 24) if quick else (4, 8, 16, 24, 32, 48, 64)):
            if rounds not in per_comp:
                per_comp[rounds] = _compress_seconds(rounds, 2000 if quick else 6000)
            r = search_zeros(rounds, zeros, max_seconds=here)
            equivalent = r["seconds"] / per_comp[rounds] if r["verdict"] == "SAT" else None
            print(f"  {rounds:2d} rounds  {r['clauses']:>7,} clauses  build {r['build_seconds']:5.2f}s  "
                  f"{r['verdict']:<13} {r['conflicts']:>4,} conflicts {r['decisions']:>5,} decisions  "
                  f"solve {r['seconds']:6.2f}s"
                  + (f"  = {equivalent:,.0f} compressions-equivalent" if equivalent else ""))
        print("  A capped row is not a hardness result. It is the statement that this Python")
        print("  CDCL did not finish; the depth at which that starts is reported, not explained.")

    print("\n=== what this measures and what it does not ===")
    print("The encoder is checked against sha256.compress at every round count solved, and")
    print("at all 64 rounds by unit propagation in tests/test_sha256_cnf.py, so a negative")
    print("here is about SHA-256 and not about a broken model.")
    print("The solver is a teaching CDCL: no watched literals, no VSIDS, full clause scan.")
    print("A tuned engine is orders of magnitude faster, so the timings are a floor on how")
    print("badly search loses — and they are ratios, never a complexity claim.")
    print("Nothing here reaches full-round SHA-256. Full-round mining on live difficulty costs")
    print("~2^79 trials; no row in this file is close enough to price a shortcut.")


if __name__ == "__main__":
    main()
