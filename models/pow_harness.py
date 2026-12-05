"""Bitcoin proof-of-work harness (WP2).

Models the object the research programme has to reason about: an 80-byte block
header, the nBits compact target encoding, and the search space a miner actually
explores. `simulate` computes time-to-block from a measured hash rate instead of
grinding, so nothing here burns electricity to produce a number nobody validated.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, replace
from typing import Callable, Iterator

HEADER_BYTES = 80
HASH_BYTES = 32
NONCE_OFFSET = HEADER_BYTES - 4
GENESIS_BITS = 0x1D00FFFF

from models.sha256 import sha256d  # noqa: E402


def nbits_to_target(bits: int) -> int:
    """Decode the compact nBits encoding into a 256-bit target."""
    if not 0 <= bits <= 0xFFFFFFFF:
        raise ValueError(f"nBits out of range: {bits:#x}")
    exponent = (bits >> 24) & 0xFF
    mantissa = bits & 0x007FFFFF
    negative = bool(bits & 0x00800000)
    if negative:
        raise ValueError(f"negative nBits rejected by consensus rules: {bits:#x}")

    shift = 8 * (exponent - 3)
    if shift >= 0:
        return mantissa << shift
    return mantissa >> (-shift)


def target_to_nbits(target: int) -> int:
    """Encode a target into nBits. Round-trips with nbits_to_target for the
    canonical (floor-mantissa) form; the encoding is lossy for arbitrary values."""
    if target <= 0:
        raise ValueError("target must be positive; 0 has no canonical nBits form")

    size = (target.bit_length() + 7) // 8
    if size <= 3:
        exponent, mantissa = 3, target << (8 * (3 - size))
    else:
        exponent, mantissa = size, target >> (8 * (size - 3))

    # Test the high bit before any masking: masking first hides the very condition
    # that forces the exponent up, which silently drops 8 bits of the target.
    if mantissa & 0x00800000:
        mantissa >>= 8
        exponent += 1
    return (exponent << 24) | mantissa


def difficulty(target: int, pow_limit_bits: int = GENESIS_BITS) -> float:
    return nbits_to_target(pow_limit_bits) / target if target else float("inf")


def hashes_from_difficulty(diff: float) -> float:
    """Expected trials to mine a block at a given difficulty."""
    return diff * (2**32)


def seconds_to_block(diff: float, hash_rate_hps: float) -> float:
    return hashes_from_difficulty(diff) / hash_rate_hps


@dataclass(frozen=True)
class BlockHeader:
    version: int
    prev_block: str  # display hex, big-endian, as RPC reports it
    merkle_root: str  # display hex
    timestamp: int
    bits: int
    nonce: int

    def serialize(self) -> bytes:
        if len(self.prev_block) != 64 or len(self.merkle_root) != 64:
            raise ValueError("prev_block and merkle_root must be 64-hex-char display strings")
        return (
            struct.pack("<i", self.version)
            + bytes.fromhex(self.prev_block)[::-1]
            + bytes.fromhex(self.merkle_root)[::-1]
            + struct.pack("<I", self.timestamp)
            + struct.pack("<I", self.bits)
            + struct.pack("<I", self.nonce)
        )

    def block_hash(self) -> str:
        """Display-hex block hash, leading zeros visible."""
        return sha256d(self.serialize())[::-1].hex()

    def hash_int(self) -> int:
        """PoW comparison value: SHA-256d read little-endian."""
        return int.from_bytes(sha256d(self.serialize()), "little")

    def target(self) -> int:
        return nbits_to_target(self.bits)

    def meets_target(self) -> bool:
        return self.hash_int() < self.target()


def parse_header(raw: bytes) -> BlockHeader:
    """Decode an 80-byte wire header. Inverse of BlockHeader.serialize()."""
    if len(raw) != HEADER_BYTES:
        raise ValueError(f"header must be {HEADER_BYTES} bytes, got {len(raw)}")
    version, = struct.unpack("<i", raw[0:4])
    timestamp, bits, nonce = struct.unpack("<3I", raw[68:80])
    return BlockHeader(
        version=version,
        prev_block=raw[4:36][::-1].hex(),
        merkle_root=raw[36:68][::-1].hex(),
        timestamp=timestamp,
        bits=bits,
        nonce=nonce,
    )


def header_tail_block(block16: bytes) -> bytes:
    """The second 64-byte block of an 80-byte header, padding included."""
    if len(block16) != 16:
        raise ValueError(f"expected the trailing 16 header bytes, got {len(block16)}")
    out = block16 + b"\x80"
    return out + b"\x00" * ((56 - len(out)) % 64) + struct.pack(">Q", HEADER_BYTES * 8)


def sha256d_from_midstate(mid: bytes, tail_block: bytes) -> bytes:
    """SHA-256d of an 80-byte header given the midstate of its first 64 bytes.

    Must agree with sha256d() on the whole header; that equality is what makes any
    throughput number measured through this path trustworthy.
    """
    from models.sha256 import IV, bytes_to_state, compress, state_to_bytes

    digest = state_to_bytes(compress(bytes_to_state(mid), tail_block))
    return state_to_bytes(
        compress(tuple(IV), digest + b"\x80" + b"\x00" * 23 + struct.pack(">Q", 256))
    )


def measure_pow_rate(budget_s: float = 1.0) -> dict:
    """Measured SHA-256d attempts per second on this machine, naive and midstate.

    Quoting a capability estimate against an unmeasured rate is how these
    conversations end up with a number that looks precise and is wrong.
    """
    import time

    from models.sha256 import midstate

    template = BlockHeader(1, "00" * 32, "11" * 32, 0, GENESIS_BITS, 0)
    wire = bytearray(template.serialize())
    head_block = bytes(wire[:64])

    def naive(budget: float) -> float:
        start, n = time.perf_counter(), 0
        while time.perf_counter() - start < budget:
            for _ in range(500):
                struct.pack_into("<I", wire, NONCE_OFFSET, n)
                sha256d(bytes(wire))
                n += 1
        return n / (time.perf_counter() - start)

    def with_midstate(budget: float) -> float:
        # Measured through sha256d_from_midstate, the same function the test suite
        # checks against sha256d(): the number must describe a correct code path.
        mid = midstate(head_block)
        block = bytearray(header_tail_block(bytes(wire[64:80])))
        start, n = time.perf_counter(), 0
        while time.perf_counter() - start < budget:
            for _ in range(500):
                struct.pack_into("<I", block, 12, n)
                sha256d_from_midstate(mid, bytes(block))
                n += 1
        return n / (time.perf_counter() - start)

    naive_rate = naive(budget_s)
    midstate_rate = with_midstate(budget_s)
    return {
        "naive_hps": naive_rate,
        "midstate_hps": midstate_rate,
        "midstate_speedup": midstate_rate / naive_rate,
    }


def nonces(start: int = 0, limit: int | None = None) -> Iterator[int]:
    n = start
    while limit is None or n < start + limit:
        yield n
        n += 1


def find_nonce(header: BlockHeader, *, start: int = 0, limit: int = 2**32 - 1) -> int | None:
    """Brute-force the 32-bit nonce field. Returns None if the field is exhausted."""
    target = header.target()
    for nonce in nonces(start, limit):
        if int.from_bytes(sha256d(replace(header, nonce=nonce).serialize()), "little") < target:
            return nonce
    return None


def search_space_size(*, nonce_bits: int = 32, extra_nonce_bits: int = 0) -> int:
    """Size of the space a header template exposes. A template with fewer bits than
    the difficulty demands cannot be mined regardless of hash rate."""
    return 2 ** (nonce_bits + extra_nonce_bits)


def simulate(diff: float, hash_rate_hps: float) -> dict:
    trials = hashes_from_difficulty(diff)
    space = search_space_size()
    needed_bits = max(0, math.ceil(math.log2(trials))) if trials > 1 else 0
    return {
        "difficulty": diff,
        "expected_trials": trials,
        "expected_seconds": trials / hash_rate_hps,
        "nonce_field_only": space,
        "nonce_field_sufficient": space >= trials,
        "required_extra_nonce_bits": max(0, needed_bits - 32),
    }


MerkleFn = Callable[[int], str]


def scan_extra_nonce(
    header: BlockHeader, merkle_for: MerkleFn, *, attempts: int = 2**20
) -> tuple[int, int] | None:
    """Walk the extraNonce space, rebuilding the Merkle root per candidate.

    This is where the space beyond the 32-bit nonce field comes from in practice.
    """
    for extra in range(attempts):
        candidate = replace(header, merkle_root=merkle_for(extra), nonce=0)
        h = int.from_bytes(sha256d(candidate.serialize()), "little")
        if h < candidate.target():
            return extra, 0
    return None
