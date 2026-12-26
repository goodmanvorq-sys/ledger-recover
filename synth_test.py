import random, time
from fpylll import BKZ, GSO, IntegerMatrix, LLL

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def synth_pairs(d, m, signed=True, bits=6, seed=1):
    rng = random.Random(seed)
    pairs = []
    for _ in range(m):
        u = rng.randrange(0, 1 << (256 - bits))
        k = (u << bits) | 1
        if signed and rng.random() < 0.5:
            k = N - k
        e = rng.randrange(1, N)
        pairs.append((e, (k + e * d) % N))
    return pairs


def try_code(pairs, d, bits=6, bkz_block=30, bkz_loops=8):
    inv = pow(2, -bits, N)
    m = len(pairs)
    bound = 1 << (256 - bits)
    scale = 1 << bits
    center_d = N // 2
    dim = m + 2
    M = IntegerMatrix(dim, dim)
    data = [((e * inv) % N, (s * inv) % N) for e, s in pairs]
    for i in range(m):
        M[i, i] = scale * N
    for i, (e, _s) in enumerate(data):
        M[m, i] = scale * (e % N)
    M[m, m] = 1
    for i, (_e, s) in enumerate(data):
        M[m + 1, i] = scale * (s % N)
    M[m + 1, m] = center_d
    M[m + 1, dim - 1] = scale * bound
    target = scale * bound
    LLL.reduction(M)
    gso = GSO.Mat(M, float_type="mpfr")
    gso.update_gso()
    BKZ.Reduction(gso, LLL.Reduction(gso), BKZ.Param(block_size=bkz_block, max_loops=bkz_loops))()
    for i in range(dim):
        if abs(M[i, dim - 1]) != target:
            continue
        sign = 1 if M[i, dim - 1] > 0 else -1
        cand = (center_d - sign * M[i, m]) % N
        if cand == d:
            return True
    return False


def main():
    d0 = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF % N
    nt = 8
    for bkz_block in (30,):
        for m in (52, 56, 60, 64, 72, 80, 96, 128):
            ok = 0
            t0 = time.time()
            for seed in range(nt):
                d = (d0 + 7919 * seed) % N
                pairs = synth_pairs(d, m, signed=True, seed=seed + 1)
                try:
                    if try_code(pairs, d, bkz_block=bkz_block, bkz_loops=8):
                        ok += 1
                except Exception as ex:
                    print("ERR", ex, flush=True)
            print("RESULT bkz=%d signed=True m=%d ok=%d/%d t=%.1f" % (bkz_block, m, ok, nt, time.time() - t0), flush=True)
    # bkz variations at borderline
    for bkz_block in (35, 40):
        for m in (52, 56):
            ok = 0
            t0 = time.time()
            for seed in range(nt):
                d = (d0 + 7919 * seed) % N
                pairs = synth_pairs(d, m, signed=True, seed=seed + 1)
                if try_code(pairs, d, bkz_block=bkz_block, bkz_loops=8):
                    ok += 1
            print("RESULT bkz=%d signed=True m=%d ok=%d/%d t=%.1f" % (bkz_block, m, ok, nt, time.time() - t0), flush=True)


if __name__ == "__main__":
    main()
