import importlib.util

spec = importlib.util.spec_from_file_location("rec", "recover.py")
rec = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rec)

SUSPECTS = [
    "bc1p40qw8plzksr7ndk0wfuqv3n37qarhqt5auxgtye79teg0euly4dqqw2rqs",
    "bc1putugc549nue00ur5twhk9ejmpgw0qjshqsywfcq8jss24pefxn7ss5986x",
]

for addr in SUSPECTS:
    rows = rec.collect_pairs(addr)
    pairs = [(r[0], r[1]) for r in rows]
    print("=== MOD64TEST", addr, "pairs", len(pairs), flush=True)
    scores = []
    for dm in range(64):
        cnt = 0
        for e, s in pairs:
            if ((s - e * dm) % 64) in (0, 1):
                cnt += 1
        scores.append((cnt, dm))
    scores.sort(reverse=True)
    print("top dmod:", scores[:8], flush=True)
    best = scores[0][1]
    print("best dmod", best, "matched", scores[0][0], "of", len(pairs), flush=True)
print("MOD64_DONE", flush=True)
