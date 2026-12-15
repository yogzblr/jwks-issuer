#!/usr/bin/env python3
"""Licence gate. For each Go module, list the third-party modules that are compiled in
(including test dependencies), classify each one's licence file, and fail on anything
outside Apache-2.0, MIT, BSD-2/3 and ISC.

The one documented exception (decision D-10): github.com/andydunstall/yamux (MPL-2.0),
allowed only in the agent module. Usage: licenses.py [module-dir ...]
"""
import os, re, subprocess, sys

ALLOWED = {"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC"}
EXCEPTIONS = {("agent", "github.com/andydunstall/yamux"): "MPL-2.0"}
FILES = re.compile(r"^(LICEN[CS]E|COPYING|UNLICENSE)(\.|$|-)", re.I)

def classify(text):
    t = " ".join(text.split())
    if "Apache License" in t and "Version 2.0" in t:
        return "Apache-2.0"
    if "Mozilla Public License" in t:
        return "MPL-2.0"
    if "GNU GENERAL PUBLIC LICENSE" in t.upper() or "GNU LESSER GENERAL" in t.upper() or "GNU AFFERO" in t.upper():
        return "GPL-family"
    if "Permission is hereby granted, free of charge" in t:
        return "MIT"
    if "Permission to use, copy, modify, and/or distribute this software for any purpose" in t or \
       "Permission to use, copy, modify, and distribute this software for any purpose" in t:
        return "ISC"
    if "Redistribution and use in source and binary forms" in t:
        if "Neither the name" in t or "endorse or promote" in t:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    return "UNKNOWN"

def modules(mod):
    out = subprocess.run(["go", "list", "-deps", "-test", "-f",
                          "{{if .Module}}{{if not .Module.Main}}{{.Module.Path}} {{.Module.Dir}}{{end}}{{end}}", "./..."],
                         cwd=mod, capture_output=True, text=True)
    if out.returncode != 0:
        print(out.stderr, file=sys.stderr); sys.exit(2)
    return sorted({tuple(l.split(" ", 1)) for l in out.stdout.splitlines() if l.strip()})

def licence_of(d):
    found = []
    for f in sorted(os.listdir(d)):
        if FILES.match(f) and os.path.isfile(os.path.join(d, f)):
            found.append(classify(open(os.path.join(d, f), errors="replace").read()))
    found = [x for x in found if x != "UNKNOWN"] or ["UNKNOWN"]
    return found[0]

def main():
    mods = sys.argv[1:] or ["issuer", "agent", "ocsp", "test/e2e"]
    bad = 0
    for m in mods:
        if not os.path.exists(os.path.join(m, "go.mod")):
            continue
        deps = modules(m)
        print(f"== {m}: {len(deps)} third-party module(s)")
        for path, d in deps:
            lic = licence_of(d)
            key = (m, path)
            if lic in ALLOWED:
                print(f"   ok        {lic:13} {path}")
            elif EXCEPTIONS.get(key) == lic:
                print(f"   EXCEPTION {lic:13} {path} (D-10, agent only)")
            else:
                print(f"   FAIL      {lic:13} {path}"); bad += 1
    if bad:
        print(f"licence gate: {bad} module(s) not allowed", file=sys.stderr); sys.exit(1)
    print("licence gate: ok")

main()
