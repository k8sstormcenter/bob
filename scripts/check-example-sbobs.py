#!/usr/bin/env python3
# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0; see LICENSE.
# All trademarks are expressly reserved.

"""
Checks the staged example files against a base revision before a pull request opens.

usage: check-example-sbobs.py <base revision> <report file>

It stops (exit 1) when a changed file
  - carries a generator ref other than the one all changed files share,
  - has an open that names no process,
  - lost an entry the base file had: an exec, open or network peer that no entry of the new file covers
    (a literal argv where the base had an expression, a literal path where the base had a wildcard,
    fewer flags or processes on a path, or nothing),
and when a file under example/ is deleted.
Only the generator ref, processes added to an open and new files may differ.
"""

import fnmatch
import re
import subprocess
import sys

import yaml

REF_KEYS = ("sbob/generator-ref", "signature.kubescape.io/generator-ref")
STAND_INS = ("a1", "1", "0123456789abcdef")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def profile(text):
    try:
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    except yaml.YAMLError:
        return None
    for d in docs:
        if d.get("kind") == "ContainerProfile":
            return d
    return None


def generator_ref(doc):
    meta = doc.get("metadata") or {}
    for part in ("annotations", "labels"):
        for k in REF_KEYS:
            v = (meta.get(part) or {}).get(k)
            if v:
                return str(v)
    return ""


def spec(doc):
    return doc.get("spec") or {}


def execs(s):
    return [(e.get("path"), tuple(str(a) for a in e.get("args") or []), e.get("argsRegex") or "") for e in s.get("execs") or []]


def regex_admits(rx, args):
    try:
        x = re.compile(rx)
    except re.error:
        return False
    if "⋯" not in " ".join(args):
        return x.fullmatch(" ".join(args)) is not None
    return any(x.fullmatch(" ".join(args).replace("⋯", s)) for s in STAND_INS)


def exec_covered(old, new):
    path, args, rx = old
    for p, a, r in new:
        if p != path:
            continue
        if (a, r) == (args, rx) or not a and not r:
            return True
        if args and r and regex_admits(r, args):
            return True
    return False


def opens(s):
    return [(o.get("path") or "", frozenset(o.get("processes") or []), frozenset(o.get("flags") or [])) for o in s.get("opens") or []]


def path_covered(path, pattern):
    if pattern == path:
        return True
    g = pattern.replace("⋯", "*")
    return "*" in g and fnmatch.fnmatchcase(path.replace("⋯", "x"), g)


def open_covered(old, new):
    path, procs, flags = old
    return any(path_covered(path, p) and (not pr or not procs or procs <= pr) and (not fl or flags <= fl) for p, pr, fl in new)


def peers(s):
    out = []
    for k in ("ingress", "egress"):
        for n in s.get(k) or []:
            n = dict(n)
            n.pop("identifier", None)
            out.append((k, yaml.safe_dump(n, sort_keys=True)))
    return out


def lost(base, head):
    b, h = spec(base), spec(head)
    he, ho, hp = execs(h), opens(h), set(peers(h))
    out = []
    for e in execs(b):
        if not exec_covered(e, he):
            out.append("exec %s %s" % (e[0], (" ".join(e[1]) or e[2])[:160]))
    for o in opens(b):
        if not open_covered(o, ho):
            out.append("open %s %s [%s]" % (o[0], ",".join(sorted(o[1]))[:120], ",".join(sorted(o[2]))))
    for p in peers(b):
        if p not in hp:
            out.append("%s %s" % (p[0], p[1].replace("\n", " ")[:160]))
    return out


def main():
    base, report = sys.argv[1], sys.argv[2]
    rows = git("diff", "--cached", "--name-status", "--no-renames", base, "--", "example").splitlines()
    refs, unnamed, narrower, deleted = {}, [], [], []
    for row in rows:
        status, path = row.split("\t", 1)
        if not path.endswith(".yaml"):
            continue
        if status == "D":
            if profile(git("show", "%s:%s" % (base, path))):
                deleted.append(path)
            continue
        head = profile(open(path, encoding="utf-8").read())
        if not head:
            continue
        refs.setdefault(generator_ref(head) or "(none)", []).append(path)
        n = sum(1 for o in opens(spec(head)) if not o[1])
        if n:
            unnamed.append("%s: %d opens name no process" % (path, n))
        if status == "M":
            old = profile(git("show", "%s:%s" % (base, path)))
            if old:
                narrower += ["%s: %s" % (path, x) for x in lost(old, head)]
    stop = len(refs) > 1 or unnamed or narrower or deleted
    with open(report, "w", encoding="utf-8") as f:
        f.write("### Example check against %s: %s\n\n" % (base, "STOPPED, no pull request" if stop else "passed"))
        f.write("%d changed files; generator refs: %s\n\n" % (sum(len(v) for v in refs.values()), ", ".join("%s (%d files)" % (k, len(v)) for k, v in sorted(refs.items())) or "none"))
        for title, items in (("Opens without processes", unnamed), ("Entries narrower than or gone from the base", narrower), ("Deleted example files", deleted)):
            if items:
                f.write("**%s** (%d)\n\n" % (title, len(items)))
                f.writelines("- `%s`\n" % i for i in items[:200])
                f.write("\n")
        if len(refs) > 1:
            f.write("**More than one generator ref**\n\n")
            f.writelines("- %s: %s\n" % (k, ", ".join(v[:5])) for k, v in sorted(refs.items()))
    return 1 if stop else 0


if __name__ == "__main__":
    sys.exit(main())
