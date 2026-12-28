#!/usr/bin/python3 -I
# In the lab only: works out the complete list of calls of each lock from its TEXT and the groups of this systemd.
# It does not read the running unit, so the inventory compares two things that were made in two ways.
# usage: expand-calls.py <release> <calls.json> <lock.conf>...
import json, os, re, subprocess, sys
G = {}; cur = None
for l in subprocess.run(['systemd-analyze', 'syscall-filter', '--no-pager'], capture_output=True, text=True, env={'PATH': '/usr/bin:/bin', 'SYSTEMD_COLORS': '0'}).stdout.splitlines():
    l = re.sub(r'\x1b\[[0-9;]*m', '', l)    # systemd 255 colours even a pipe
    if l.startswith('@'): cur = l.strip(); G[cur] = set()
    elif l.startswith('    ') and cur and not l.strip().startswith('#'): G[cur].add(l.strip())
    elif l.startswith('#'): cur = None
def ex(n):
    if n.startswith('@') and n not in G: sys.exit('unknown group ' + n)
    return set().union(*(ex(x) for x in G[n])) if n in G else {n}
rel, out = sys.argv[1:3]; J = json.load(open(out)) if os.path.exists(out) else {}; J[rel] = {}
for f in sys.argv[3:]:
    have = set()
    for l in open(f):
        if not l.startswith('SystemCallFilter='): continue
        v = l.split('=', 1)[1].split()
        if not v: have = set(); continue
        inv = v[0].startswith('~'); v[0] = v[0].lstrip('~'); s = set().union(*(ex(x) for x in v))
        have = have - s if inv else have | s | ex('@default')
    J[rel][re.sub(r'[0-9.]+', '', os.path.basename(f)[:-5].split('@')[0])] = sorted(have)
json.dump(J, open(out, 'w'), indent=0)
