import collections, glob, json, os, re, sys

d, pair = sys.argv[1], sys.argv[2]
first, _, second = pair.partition(" to ")
rows = collections.Counter()
unbound = collections.Counter()
subjects = {}
for f in sorted(glob.glob(d + "/*/*-second-cluster-R*.jsonl")):
    m = re.match(r"(.+)-second-cluster-(R\d+)\.jsonl$", os.path.basename(f))
    for line in open(f, errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except ValueError:
            continue
        k = (m.group(1), m.group(2), e.get("ctr") or "?")
        rows[k] += 1
        if not e.get("profiled", True):
            unbound[k] += 1
        a = e.get("arguments") or {}
        s = a.get("path") or a.get("capability") or re.sub(r" with PID \d+", "", a.get("message") or "")
        s = re.sub(r"[|`\r\n]", " ", "%s %s" % (e.get("comm") or "?", s))[:100]
        subjects.setdefault(k, collections.Counter())[s] += 1
print("### Alerts on the second cluster (%s) under the SBoBs learned on the first (%s), per rule and container" % (second, first))
print()
if not rows:
    print("No alert on the second cluster.")
    sys.exit(0)
print("| application | rule | container | alerts | of them without a profile | distinct subjects | most frequent subject |")
print("|---|---|---|---|---|---|---|")
for k in sorted(rows):
    top, n = subjects[k].most_common(1)[0]
    print("| %s | %s | %s | %d | %d | %d | `%s` (%d) |" % (k[0], k[1], k[2], rows[k], unbound[k], len(subjects[k]), top, n))
print()
rules = collections.Counter()
for k, n in rows.items():
    rules[k[1]] += n
print("%d alerts in %d containers: %s" % (sum(rows.values()), len({(k[0], k[2]) for k in rows}), ", ".join("%s %d" % x for x in sorted(rules.items()))))
