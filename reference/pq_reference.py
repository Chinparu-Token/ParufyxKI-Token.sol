"""Referenzimplementierung (Off-Chain) zu PQGuardHub.sol.

Bildet Schluesselerzeugung, Signieren und die Pruefung exakt wie der Contract ab:
Lamport-Einmalsignatur (keccak256) + Merkle-Baum ueber 2**depth Einmalschluessel.
Reine Standardbibliothek, inklusive eigenem Keccak-256 (hashlib hat nur SHA3, das anders aufgefuellt wird).
"""
import os

MASK = 0xFFFFFFFFFFFFFFFF
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rol(v, n):
    n %= 64
    return ((v << n) | (v >> (64 - n))) & MASK if n else v


def _keccak_f(a):
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[x + 5 * y], ROT[x][y])
        a = [
            b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y] & MASK)
            for y in range(5)
            for x in range(5)
        ]
        a[0] ^= RC[rnd]
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data) + b"\x01"
    while len(padded) % rate:
        padded += b"\x00"
    padded[-1] |= 0x80
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        state = _keccak_f(state)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


def word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def addr_word(a: bytes) -> bytes:
    assert len(a) == 20
    return b"\x00" * 12 + a


# ------------------------------------------------------------------ Schluessel
def derive_secret(seed: bytes, key_index: int, bit_pos: int, side: int) -> bytes:
    return keccak256(seed + word(key_index) + word(bit_pos) + word(side))


def pk_hashes(seed: bytes, key_index: int):
    """512 Hashes in der Reihenfolge pk[2*i], pk[2*i+1] wie im Contract."""
    out = []
    for i in range(256):
        for side in (0, 1):
            out.append(keccak256(derive_secret(seed, key_index, i, side)))
    return out


def leaf(seed: bytes, key_index: int) -> bytes:
    pk_digest = keccak256(b"".join(pk_hashes(seed, key_index)))
    return keccak256(b"\x00" + pk_digest)


def node(left: bytes, right: bytes) -> bytes:
    return keccak256(b"\x01" + left + right)


def build_tree(seed: bytes, depth: int):
    level = [leaf(seed, k) for k in range(2 ** depth)]
    levels = [level]
    while len(level) > 1:
        level = [node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels  # levels[-1][0] ist die Wurzel


def merkle_proof(levels, index: int):
    proof = []
    for lvl in levels[:-1]:
        proof.append(lvl[index ^ 1])
        index >>= 1
    return proof


# ------------------------------------------------------------------ Nachricht & Signatur
ACTION_DOMAIN = keccak256(b"PQGuardHub.v1.action")
ROTATE_TAG = keccak256(b"PQGuardHub.v1.rotateRoot")


def message_digest(chain_id: int, hub: bytes, project: bytes, action_hash: bytes, index: int) -> bytes:
    # abi.encode(bytes32, uint256, address, address, bytes32, uint32) = 6 Woerter
    return keccak256(
        ACTION_DOMAIN + word(chain_id) + addr_word(hub) + addr_word(project) + action_hash + word(index)
    )


def bit(digest: bytes, i: int) -> int:
    return (int.from_bytes(digest, "big") >> (255 - i)) & 1


def sign(seed: bytes, levels, index: int, digest: bytes):
    revealed, other = [], []
    for i in range(256):
        b = bit(digest, i)
        revealed.append(derive_secret(seed, index, i, b))
        other.append(keccak256(derive_secret(seed, index, i, 1 - b)))
    return {"index": index, "revealed": revealed, "other": other, "proof": merkle_proof(levels, index)}


class VerifyError(Exception):
    pass


def verify(root: bytes, used: set, digest: bytes, sig: dict):
    """Spiegel von PQGuardHub._verifyAndConsume (ohne Lizenz). `used` ersetzt die Bitmap."""
    depth = len(sig["proof"])
    if depth > 32:
        raise VerifyError("BadProof")
    if sig["index"] >= (1 << depth):
        raise VerifyError("BadIndex")
    if sig["index"] in used:
        raise VerifyError("KeyAlreadyUsed")
    pk = [b""] * 512
    for i in range(256):
        h = keccak256(sig["revealed"][i])
        if bit(digest, i) == 0:
            pk[2 * i], pk[2 * i + 1] = h, sig["other"][i]
        else:
            pk[2 * i], pk[2 * i + 1] = sig["other"][i], h
    cur = keccak256(b"\x00" + keccak256(b"".join(pk)))
    idx = sig["index"]
    for sib in sig["proof"]:
        cur = node(cur, sib) if idx & 1 == 0 else node(sib, cur)
        idx >>= 1
    if cur != root:
        raise VerifyError("BadSignature")
    used.add(sig["index"])


def new_seed() -> bytes:
    return os.urandom(32)
