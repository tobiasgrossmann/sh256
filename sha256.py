"""Bit-exact SHA-256 per FIPS 180-4, written from the specification.

Constants are derived from their defining property (top 32 bits of the fractional
part of the cube root of the first 64 primes, and of the square root of the first
8 primes) instead of being transcribed, so a transcription error cannot pass silently.
`rounds` is configurable for the reduced-round work in WP3/WP4.
"""

from __future__ import annotations

import struct
from decimal import Decimal, getcontext

MASK32 = 0xFFFFFFFF
BLOCK_BYTES = 64
DIGEST_BITS = 256


def _primes(count: int) -> list[int]:
    out: list[int] = []
    n = 2
    while len(out) < count:
        for d in range(2, int(n**0.5) + 1):
            if n % d == 0:
                break
        else:
            out.append(n)
        n += 1
    return out


def _frac_bits(value: Decimal, work: int, out_bits: int) -> int:
    """Top `out_bits` bits of the fractional part of `value`."""
    frac = value - int(value)
    scaled = int(frac * (Decimal(2) ** work))
    return scaled >> (work - out_bits)


def _derive_constants() -> tuple[list[int], list[int]]:
    work = 128
    old_prec = getcontext().prec
    getcontext().prec = work + 20
    try:
        primes = _primes(64)
        k = [
            _frac_bits(Decimal(p) ** (Decimal(1) / Decimal(3)), work, 32)
            for p in primes
        ]
        iv = [
            _frac_bits(Decimal(p).sqrt(), work, 32) for p in _primes(8)
        ]
    finally:
        getcontext().prec = old_prec
    return k, iv


K, IV = _derive_constants()

# Anchor against the values printed in FIPS 180-4. A derivation bug that shifts
# bits by one would otherwise drift unnoticed into every downstream measurement.
assert K[:4] == [0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5], K[:4]
assert K[60:64] == [0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2], K[60:64]
assert IV[:4] == [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A], IV[:4]
assert IV[4:8] == [0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19], IV[4:8]


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _pad(message: bytes) -> bytes:
    bit_len = len(message) * 8
    message += b"\x80"
    message += b"\x00" * ((56 - len(message)) % 64)
    return message + struct.pack(">Q", bit_len)


def compress(
    state: tuple[int, ...],
    block: bytes,
    *,
    rounds: int = 64,
    trace: bool = False,
) -> tuple[int, ...] | tuple[tuple[int, ...], list[tuple[int, ...]]]:
    """SHA-256 compression function. `rounds` < 64 gives the reduced-round variant.

    `trace=True` also returns the state after every round. WP4 measures activity on
    this function rather than on a copy of it, so the numbers describe the object the
    known-answer tests validate.
    """
    if len(block) != BLOCK_BYTES:
        raise ValueError(f"block must be {BLOCK_BYTES} bytes, got {len(block)}")
    if not 1 <= rounds <= 64:
        raise ValueError(f"rounds must be in 1..64, got {rounds}")

    w = list(struct.unpack(">16I", block))
    for i in range(16, rounds):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK32)

    a, b, c, d, e, f, g, h = state
    history: list[tuple[int, ...]] = []
    for i in range(rounds):
        big_sigma1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (h + big_sigma1 + ch + K[i] + w[i]) & MASK32
        big_sigma0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (big_sigma0 + maj) & MASK32

        h = g
        g = f
        f = e
        e = (d + t1) & MASK32
        d = c
        c = b
        b = a
        a = (t1 + t2) & MASK32
        if trace:
            history.append((a, b, c, d, e, f, g, h))

    final = tuple((s + v) & MASK32 for s, v in zip(state, (a, b, c, d, e, f, g, h)))
    return (final, history) if trace else final


def state_to_bytes(state: tuple[int, ...]) -> bytes:
    return struct.pack(">8I", *state)


def bytes_to_state(data: bytes) -> tuple[int, ...]:
    if len(data) != 32:
        raise ValueError(f"state must be 32 bytes, got {len(data)}")
    return tuple(struct.unpack(">8I", data))


def sha256(message: bytes, *, rounds: int = 64, state: tuple[int, ...] | None = None) -> bytes:
    if rounds < 64:
        # Reduced round count only makes sense block-wise; require whole blocks.
        if len(message) % BLOCK_BYTES:
            raise ValueError("reduced-round hashing requires a whole number of unpadded blocks")
        st = tuple(IV) if state is None else state
        for off in range(0, len(message), BLOCK_BYTES):
            st = compress(st, message[off : off + BLOCK_BYTES], rounds=rounds)
        return state_to_bytes(st)

    st = tuple(IV) if state is None else state
    padded = _pad(message)
    for off in range(0, len(padded), BLOCK_BYTES):
        st = compress(st, padded[off : off + BLOCK_BYTES], rounds=64)
    return state_to_bytes(st)


def sha256d(message: bytes) -> bytes:
    """Double SHA-256, as used by Bitcoin proof of work."""
    return sha256(sha256(message))


def midstate(message: bytes) -> bytes:
    """Chaining state after whole 64-byte blocks, before padding.

    Exposed because it is the primitive behind both the Merkle-Damgard
    length-extension behaviour and midstate mining optimisation.
    """
    if len(message) % BLOCK_BYTES:
        raise ValueError("midstate requires a whole number of blocks")
    st = tuple(IV)
    for off in range(0, len(message), BLOCK_BYTES):
        st = compress(st, message[off : off + BLOCK_BYTES], rounds=64)
    return state_to_bytes(st)
