import json, re, hashlib, collections, datetime, struct, decimal, fractions, itertools
d = {"words": re.findall(r"\w+", "the quick brown fox jumps over the lazy dog the end")}
c = collections.Counter(d["words"])
print(json.dumps(c.most_common(3)))
print(hashlib.sha256(b"tiru").hexdigest()[:16], hashlib.md5(b"x").hexdigest()[:8])
print(datetime.datetime(2024, 2, 29, 12, 0).isoformat(), struct.pack("<If", 7, 1.5).hex())
print(decimal.Decimal(1) / decimal.Decimal(7), fractions.Fraction(3, 9) + 1)
print(list(itertools.permutations("abc", 2))[:4], sorted({3, 1, 2}), f"{2**100:,}")
try:
    1 / 0
except ZeroDivisionError as e:
    print("caught", type(e).__name__, e)
