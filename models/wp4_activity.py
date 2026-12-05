"""WP4 — measured activity propagation in the SHA-256 compression function.

Section 4 of the spec asserted that the state "diffuses across all 8 words within
roughly 10 rounds". That sentence was written from intuition, not from data, and the
preimage argument in §4 rests on it. This module replaces it with measurements taken
on `sha256.compress` itself — the function the known-answer tests validate — not on a
re-implementation that could differ in the details that matter.

Three measurements:

1. `schedule_influence` / `schedule_fan_in` — exact, no sampling. Which of the 64
   expanded message words are touched by a given input word, and which input words
   a given expanded word depends on. This is the constraint a distinguisher would
   need to exploit: any word that depends on all 16 inputs is uncontrollable.
2. `activity_profile` — how fast a difference confined to one (or a few) message
   words spreads over the 256-bit chaining state, and how fast the probability of it
   staying invisible decays. This is the differential-family obstacle, quantified.
3. `avalanche_profile` — output-bit activity as a function of round count for two
   unrelated messages. The baseline the distinguisher would have to beat.

Run:  python3 wp4_activity.py            full experiment, prints tables
      python3 wp4_activity.py --quick    small sample counts, for a smoke check
"""

from __future__ import annotations

import random
import struct

from models.sha256 import BLOCK_BYTES, IV, compress

STATE_BITS = 256
UNBIASED_DIFF_BITS = 128  # half the state: what a fully diffused XOR difference looks like


def popcount(x: int) -> int:
    return x.bit_count()


# ---------------------------------------------------------------------------
# 1. Exact message-schedule dependency closure
# ---------------------------------------------------------------------------

def schedule_parents(i: int) -> tuple[int, ...]:
    """Message-schedule recurrence: W_i = W_i-16 + sigma0(W_i-15) + W_i-7 + sigma1(W_i-2)."""
    return (i - 16, i - 15, i - 7, i - 2)


def schedule_influence(start_word: int, length: int = 64) -> frozenset[int]:
    """Indices of expanded message words structurally affected by input word `start_word`.

    'Structurally' means the dependency graph allows it; additive cancellation can
    still null a specific difference. That is the point — the graph is the upper
    bound on what an attacker can control, and it is a property of the schedule,
    not of the data.
    """
    if not 0 <= start_word < 16:
        raise ValueError(f"start_word must be in 0..15, got {start_word}")
    touched = [False] * length
    touched[start_word] = True
    changed = True
    while changed:
        changed = False
        for i in range(16, length):
            if not touched[i] and any(touched[p] for p in schedule_parents(i)):
                touched[i] = True
                changed = True
    return frozenset(i for i, t in enumerate(touched) if t)


def schedule_fan_in(index: int, length: int = 64) -> frozenset[int]:
    """Which of the 16 input words determine expanded word `index`."""
    if not 0 <= index < length:
        raise ValueError(f"index must be in 0..{length - 1}, got {index}")
    seen: set[int] = set()
    stack = [index]
    while stack:
        i = stack.pop()
        if i < 16:
            seen.add(i)
            continue
        stack.extend(schedule_parents(i))
    return frozenset(seen)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _random_state(rng: random.Random) -> tuple[int, ...]:
    return tuple(rng.getrandbits(32) for _ in range(8))


def _random_block(rng: random.Random) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(BLOCK_BYTES))


def _perturbed(block: bytes, words: tuple[int, ...], rng: random.Random) -> bytes:
    """Same block with the given 32-bit message words XORed by a nonzero delta."""
    out = bytearray(block)
    for j in words:
        (value,) = struct.unpack_from(">I", block, 4 * j)
        delta = rng.getrandbits(32) or 1
        struct.pack_into(">I", out, 4 * j, value ^ delta)
    return bytes(out)


def _diff_bits(x: tuple[int, ...], y: tuple[int, ...]) -> int:
    return sum(popcount(a ^ b) for a, b in zip(x, y))


# ---------------------------------------------------------------------------
# 2. Differential activity through the state
# ---------------------------------------------------------------------------

def activity_profile(
    start_words: tuple[int, ...],
    *,
    samples: int = 1024,
    rounds: int = 64,
    seed: int = 20261203,
    base_state: tuple[int, ...] | str = "random",
) -> list[dict]:
    """Per-round statistics of a difference confined to `start_words`.

    Returns one row per round: mean active state bits (of 256; an undiffused
    difference is small, a fully diffused one sits near 128), the number of the
    eight state words carrying any difference, and the fraction of samples whose
    state difference is still exactly zero — the survival probability of the
    trivial zero-difference characteristic.
    """
    rng = random.Random(seed)
    rows = [
        {"bits": 0, "words": 0, "zero": 0, "n": 0} for _ in range(rounds)
    ]
    for _ in range(samples):
        block = _random_block(rng)
        other = _perturbed(block, start_words, rng)
        st = _random_state(rng) if base_state == "random" else tuple(base_state)

        (_, tr_a), (_, tr_b) = (
            compress(st, block, rounds=rounds, trace=True),
            compress(st, other, rounds=rounds, trace=True),
        )
        for r in range(rounds):
            d = _diff_bits(tr_a[r], tr_b[r])
            row = rows[r]
            row["bits"] += d
            row["words"] += sum(1 for x, y in zip(tr_a[r], tr_b[r]) if x != y)
            row["zero"] += int(d == 0)
            row["n"] += 1

    for r, row in enumerate(rows, start=1):
        row["round"] = r
        row["mean_bits"] = row["bits"] / row["n"]
        row["mean_words"] = row["words"] / row["n"]
        row["zero_frac"] = row["zero"] / row["n"]
    return rows


def saturation_round(rows: list[dict], fraction: float = 0.95) -> int | None:
    """First round whose mean active bits reach `fraction` of the unbiased 128."""
    target = fraction * UNBIASED_DIFF_BITS
    for row in rows:
        if row["mean_bits"] >= target:
            return row["round"]
    return None


def extinction_round(rows: list[dict]) -> int | None:
    """First round after which no sample still has an all-zero state difference."""
    for row in rows:
        if row["zero"] == 0:
            return row["round"]
    return None


# ---------------------------------------------------------------------------
# 3. Avalanche vs round count
# ---------------------------------------------------------------------------

def avalanche_profile(
    *, samples: int = 1024, rounds: int = 64, seed: int = 20261204
) -> list[dict]:
    """Output-difference size of the compression function for unrelated inputs.

    A distinguisher on `rounds` rounds has to beat this: if the output difference of
    two random inputs already looks unbiased by round r, there is nothing left to
    tell apart.
    """
    rng = random.Random(seed)
    rows = [{"bits": 0, "n": 0} for _ in range(rounds)]
    for _ in range(samples):
        st = _random_state(rng)
        _, tr_a = compress(st, _random_block(rng), rounds=rounds, trace=True)
        _, tr_b = compress(st, _random_block(rng), rounds=rounds, trace=True)
        for r in range(rounds):
            x = [(s + v) & 0xFFFFFFFF for s, v in zip(st, tr_a[r])]
            y = [(s + v) & 0xFFFFFFFF for s, v in zip(st, tr_b[r])]
            rows[r]["bits"] += _diff_bits(x, y)
            rows[r]["n"] += 1
    for r, row in enumerate(rows, start=1):
        row["round"] = r
        row["mean_bits"] = row["bits"] / row["n"]
    return rows


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

def run(samples: int = 1024) -> dict:
    schedule = {
        "influence": {
            w: sorted(schedule_influence(w)) for w in range(16)
        },
        "fan_in": {i: sorted(schedule_fan_in(i)) for i in (16, 20, 31, 47, 63)},
    }
    profiles = {
        "word0": activity_profile((0,), samples=samples),
        "word7": activity_profile((7,), samples=samples),
        "word15": activity_profile((15,), samples=samples),
        "all16": activity_profile(tuple(range(16)), samples=samples),
        "iv_state_word0": activity_profile(
            (0,), samples=samples, base_state=tuple(IV)
        ),
    }
    return {
        "schedule": schedule,
        "profiles": profiles,
        "avalanche": avalanche_profile(samples=samples),
        "samples": samples,
    }


def _print(result: dict) -> None:
    inf = result["schedule"]["influence"]
    print("\n=== MESSAGE SCHEDULE (exact, no sampling) ===")
    for w in range(16):
        touched = inf[w]
        print(
            f"W{w:<2} -> {len(touched):>2} of 64 schedule words, "
            f"first at W{touched[0]:<2} last at W{touched[-1]}"
        )
    print(f"fan-in of W16..W63 samples: {result['schedule']['fan_in']}")

    print("\n=== STATE ACTIVITY FROM A ONE-WORD MESSAGE DIFFERENCE ===")
    print("round  mean active bits (unbiased 128)   active words   P(zero difference)")
    prof = result["profiles"]["word0"]
    for row in prof:
        if row["round"] <= 16 or row["round"] % 8 == 0:
            print(
                f"{row['round']:>4}   {row['mean_bits']:>10.2f}                "
                f"{row['mean_words']:>6.2f}        {row['zero_frac']:>10.4f}"
            )
    print(
        f"saturation (>=95% of unbiased): round {saturation_round(prof)};  "
        f"zero-difference extinct by round {extinction_round(prof)}"
    )
    for name in ("word7", "word15", "all16", "iv_state_word0"):
        p = result["profiles"][name]
        print(
            f"{name:<16} saturation round {saturation_round(p)}  "
            f"final mean bits {p[-1]['mean_bits']:.2f}"
        )

    print("\n=== AVALANCHE vs ROUND COUNT (two unrelated messages) ===")
    for row in result["avalanche"]:
        if row["round"] <= 8 or row["round"] % 8 == 0:
            print(f"round {row['round']:>3}  mean output difference {row['mean_bits']:>7.2f} bits")


def main() -> None:
    import sys

    samples = 128 if "--quick" in sys.argv else 1024
    _print(run(samples=samples))


if __name__ == "__main__":
    main()
