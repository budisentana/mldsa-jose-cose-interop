"""Extract the Appendix A examples of RFC 9964 into JSON files.

Usage: python extract_rfc9964.py rfc9964.txt OUTDIR
The RFC text wraps long strings at column 72 with continuation lines starting in
column 0; page headers and footers are removed before joining.
"""
import json
import re
import sys

src, outdir = sys.argv[1], sys.argv[2]
lines = open(src, encoding="utf-8").read().replace("\f", "").splitlines()
start = next(i for i, l in enumerate(lines) if l.startswith("Appendix A.  Examples"))
end = next(i for i, l in enumerate(lines) if i > start and l.startswith("Acknowledgments"))
body = [
    l for l in lines[start:end]
    if not re.match(r"^(Prorock & Steele|RFC 9964 )", l)
]

blocks, cur, section = [], None, None
for l in body:
    if l.startswith("A.1.  JOSE"):
        section = "jose"
    elif l.startswith("A.2.  COSE"):
        section = "cose"
    if l == "{":
        cur = [l]
    elif cur is not None:
        cur.append(l)
        if l == "}":
            blocks.append((section, cur))
            cur = None

count = {"jose": 0, "cose": 0}
for section, blk in blocks:
    text = ""
    for l in blk:
        if text and l and not l[0].isspace() and l not in ("{", "}"):
            text += l          # continuation of a wrapped string
        else:
            text += "\n" + l
    obj = json.loads(text)
    if section == "jose":
        name = obj["jwk"]["alg"]
    else:
        name = {"-48": "ML-DSA-44", "-49": "ML-DSA-65", "-50": "ML-DSA-87"}[
            re.search(r"3: (-\d+)", obj["key_diag"]).group(1)]
    count[section] += 1
    with open(f"{outdir}/{section}-{name}.json", "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")
print(count)
