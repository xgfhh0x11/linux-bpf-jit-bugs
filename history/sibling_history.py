#!/usr/bin/env python3
"""Sibling fixes in the history of the Linux BPF JIT back ends.

Usage: sibling_history.py [-v] <kernel tree> <revision> [chains.tsv]

Population: non-merge commits up to <revision> that touch arch/*/net/ (the BPF
JIT back ends; arch/s390/net/pnet.c excluded) and carry a Fixes: tag.

A chain is a set of fixes of the same defect in different back ends. The chains
are listed in chains.tsv, each member checked by reading its commit message. This
script does not decide what a chain is. It (1) prints the candidates found by two
mechanical detectors, so the list can be audited, and (2) computes the numbers
from chains.tsv: for every chain the back ends, the dates, and the delay from the
first fix to each later one.
"""
import re, subprocess, sys, datetime, statistics, os

verbose = "-v" in sys.argv
args = [a for a in sys.argv[1:] if a != "-v"]
tree, rev = args[0], args[1]
chains_file = args[2] if len(args) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "chains.tsv")

def git(*a):
    return subprocess.run(["git", "-C", tree, *a], check=True, capture_output=True, text=True, errors="replace").stdout

dirs = sorted(d for d in git("ls-tree", "-d", "--name-only", rev, "arch/").split() if git("ls-tree", "-d", "--name-only", rev, d + "/net").strip())
dirs = [d + "/net" for d in dirs]
ARCH = re.compile(r"^arch/([^/]+)/net/(?!pnet)")

def commits(extra):
    out = git("log", "--no-merges", *extra, "--format=@@C%x09%H%x09%ad%x09%s%n%b%n@@F", "--date=short", "--name-only", rev, "--", *dirs)
    res = []
    for blk in out.split("@@C\t")[1:]:
        head, rest = blk.split("\n", 1)
        h, ad, s = head.split("\t", 2)
        body, files = rest.rsplit("@@F", 1)
        arches = sorted({m.group(1) for f in files.split() for m in [ARCH.match(f)] if m})
        if arches:
            res.append(dict(h=h, ad=ad, s=s, body=body, arches=arches))
    return res

allc = commits([])
fixes = commits(["--grep=^Fixes:"])
fixset = {c["h"] for c in fixes}
print(f"revision {git('rev-parse', '--short=12', rev).strip()}, back-end directories: {len(dirs)}")
print(f"commits touching the back ends: {len(allc)}; with a Fixes: tag: {len(fixes)}")
multi = [c for c in fixes if len(c["arches"]) > 1]
print(f"fixes that change more than one back end in one commit: {len(multi)}")

# detector C: a fix cites a commit that changes a different back end
def resolve(x):
    r = subprocess.run(["git", "-C", tree, "show", "--no-patch", "--format=%H", x + "^{commit}"], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None
byh = {c["h"]: c for c in allc}
cand_c = []
for c in fixes:
    text = re.sub(r"^Fixes:.*$", "", c["body"], flags=re.M)
    for x in sorted(set(re.findall(r"\b[0-9a-f]{10,40}\b", text))):
        if not re.search(r"[a-f]", x) or not re.search(r"[0-9]", x):
            continue
        H = resolve(x)
        p = byh.get(H)
        if p and H != c["h"] and set(p["arches"]) - set(c["arches"]) and (H in fixset or re.search(r"fix", p["s"], re.I)):
            cand_c.append((c, p))
# detector S: subjects of fixes in different back ends match
STOP = set("bpf jit the a an of in for to and on with when by fix fixes fixed fixing x86 x64 x86_64 arm arm64 arm32 s390 s390x ppc ppc64 ppc32 powerpc riscv rv64 rv32 mips sparc sparc64 loongarch arc net filter ebpf jits 32 64 bit is not from at as it be do".split())
def toks(s):
    return {w for w in re.sub(r"[^a-z0-9_ ]+", " ", s.lower()).split() if len(w) > 1 and w not in STOP}
single = [(c, toks(c["s"])) for c in fixes if len(c["arches"]) == 1]
single = [(c, t) for c, t in single if len(t) >= 2]
cand_s = []
for i, (a, ta) in enumerate(single):
    for b, tb in single[i + 1:]:
        if a["arches"] != b["arches"]:
            n = len(ta & tb)
            if n >= 2 and n / len(ta | tb) >= 0.6:
                cand_s.append((a, b))
print(f"candidate pairs: {len(cand_c)} by citation, {len(cand_s)} by subject")
if verbose:
    for a, b in cand_c + cand_s:
        print("   ", a["h"][:12], a["ad"], a["arches"], a["s"], "\n      ", b["h"][:12], b["ad"], b["arches"], b["s"])

# the chains
chains = {}
for line in open(chains_file):
    if line.startswith("#") or not line.strip():
        continue
    cid, title, h, how = line.rstrip("\n").split("\t")
    H = resolve(h)
    assert H, h
    c = byh.get(H)
    assert c, f"{h} does not touch a back end"
    chains.setdefault(cid, dict(title=title, m=[]))["m"].append(dict(c, how=how, tag=H in fixset))
day = lambda s: datetime.date.fromisoformat(s)
lags, rows, late, members, tagged = [], [], 0, 0, 0
for cid, ch in chains.items():
    m = sorted(ch["m"], key=lambda c: c["ad"])
    first = day(m[0]["ad"])
    arches = []
    for c in m:
        for a in c["arches"]:
            if a not in arches:
                arches.append(a)
    ls = [(day(c["ad"]) - first).days for c in m if c["arches"] != m[0]["arches"]]
    span = max(ls) if ls else 0
    lags += ls
    members += len(m)
    tagged += sum(c["tag"] for c in m)
    late += span > 30
    rows.append((m[0]["ad"], cid, ch["title"], len(arches), ",".join(arches), m[-1]["ad"], span, "".join(sorted({c["how"] for c in m}))))
print()
print("first fix   chain      back ends  last fix    span(days)  found  title / back ends in order")
for r in sorted(rows):
    print(f"{r[0]}  {r[1]:<10} {r[3]:>5}      {r[5]}  {r[6]:>6}      {r[7]:<4}   {r[2]} [{r[4]}]")
print()
print(f"chains: {len(chains)}; member commits: {members}, of which {tagged} carry a Fixes: tag ({100*tagged/len(fixes):.1f}% of the {len(fixes)} tagged fixes)")
print(f"chains completed within 30 days: {len(chains)-late}; chains that took longer: {late}")
lags.sort()
late_l = [l for l in lags if l > 30]
print(f"delays from the first fix to each later back end: n={len(lags)}, median {statistics.median(lags)} days, max {max(lags)} days")
print(f"delays over 30 days: n={len(late_l)}, median {statistics.median(late_l)} days, mean {statistics.mean(late_l):.0f} days")
