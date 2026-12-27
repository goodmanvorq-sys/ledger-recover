import json, sys, importlib.util, random

spec = importlib.util.spec_from_file_location("rec", "recover.py")
rec = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rec)
N = rec.CURVE_N

rng = random.Random(7)
d = rng.randrange(1, N)
pairs = []
for _ in range(64):
    u = rng.randrange(0, 1 << 250)
    k = (u << 6) | 1
    if rng.random() < 0.5:
        k = N - k
    e = rng.randrange(1, N)
    pairs.append((e, (k + e * d) % N))
res = rec.recover_private_key(pairs, bits=6, lsb=True, bkz_block=30, bkz_loops=8)
print("SYNTH_OK", res is not None and res[0] == d, flush=True)
if res:
    print("SYNTH_CAND", "%064x" % res[0], "true", "%064x" % d, flush=True)
print("DIAG3_DONE", flush=True)
