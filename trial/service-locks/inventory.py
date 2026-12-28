#!/usr/bin/python3 -I
# Inventory of one running service, taken from inside its limits. Status questions only: nothing is
# written, started, connected to or sent. For each different process of the unit it enters the mount
# and network view and the root folder of that process, lists every name as root, takes the account,
# groups and rights of that process, and asks for each name what this account may do with it.
# usage: inventory.py <unit> [allowed.json calls.json release] [--no-start] [--limit=SECONDS]
# exit 0: complete, all on the list. 1: something is not on the list. 2: no process. 3: not complete. 2 and 3 count as not clean.
import ctypes, errno, io, json, os, pwd, grp, re, select, signal, stat, subprocess, sys, time
T0 = float(next((a.split('=')[1] for a in sys.argv if a.startswith('--t0=')), time.time())); TRY = int(next((a.split('=')[1] for a in sys.argv if a.startswith('--try=')), 1)); sys.stdout = io.StringIO(); libc = ctypes.CDLL(None, use_errno=True)
CAPS = "chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable net_bind_service net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio sys_chroot sys_ptrace sys_pacct sys_admin sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease audit_write audit_control setfcap mac_override mac_admin syslog wake_alarm block_suspend audit_read perfmon bpf checkpoint_restore".split()
# calls worth a reason of their own. The comparison uses the complete list of the release, not this one.
WATCH = "ptrace process_vm_readv process_vm_writev pidfd_getfd kcmp process_madvise mount umount2 move_mount open_tree fsopen fsmount mount_setattr pivot_root chroot setns unshare open_by_handle_at bpf perf_event_open init_module finit_module kexec_load userfaultfd io_uring_setup keyctl add_key request_key swapon reboot settimeofday clock_settime sethostname syslog".split()
# settings of the closed list that leave no mark in the view, or only half a mark
SETTINGS = "NoNewPrivileges PrivateIPC PrivateDevices ProtectProc ProcSubset ProtectKernelTunables ProtectKernelModules ProtectKernelLogs ProtectControlGroups ProtectClock ProtectHostname RestrictNamespaces RestrictRealtime RestrictSUIDSGID LockPersonality MemoryDenyWriteExecute RemoveIPC UMask SystemCallArchitectures RestrictAddressFamilies".split()
args = [a for a in sys.argv[1:] if not a.startswith('--')]; unit = args[0]
LIMIT = float(next((a.split('=')[1] for a in sys.argv if a.startswith('--limit=')), 60))
def rd(p):
    try:
        with open(p) as f: return f.read()
    except OSError: return ''
def status(p):
    s = rd(f'/proc/{p}/status'); g = lambda k: (re.search(r'^' + k + r':[ \t]*(.*)$', s, re.M) or [0, ''])[1]
    return dict(name=g('Name'), uid=int((g('Uid').split() or ['0'])[0]), gid=int((g('Gid').split() or ['0'])[0]), uids=sorted({int(x) for x in g('Uid').split()}), gids=sorted({int(x) for x in g('Gid').split()}), groups=[int(x) for x in g('Groups').split()],
                prm=int(g('CapPrm') or '0', 16), eff=int(g('CapEff') or '0', 16), bnd=int(g('CapBnd') or '0', 16), nnp=g('NoNewPrivs'), sec=g('Seccomp'), ppid=g('PPid'))
names = lambda c: [n for i, n in enumerate(CAPS) if c >> i & 1]
def acc(u):
    try: return pwd.getpwuid(u).pw_name
    except KeyError: return str(u)
def grpn(g):
    try: return grp.getgrgid(g).gr_name
    except KeyError: return str(g)
KINDS = 'account groups rights limit rwmount rw rwfiles exec programs sockets pipes names ports devices files handles signals shares varlib settings calls outside'.split()
allowed = None
if len(args) > 1:
    J = json.load(open(args[1])); key = re.sub(r'[0-9.]+', '', unit.split('@')[0]); S = J[key]; want = json.load(open(args[2]))[args[3]][key]
    for part in (J['every service'], S):
        for role, kinds in part.items():
            for kind, l in kinds.items():
                if kind not in KINDS: sys.exit(f'{role} {kind}: nothing is compared with this kind')
                for x in l:
                    if kind == 'sockets' and not re.search(r'\\\((may connect|no right to connect)\\\)$', x['is']): sys.exit(f'{role} {kind} {x["is"]}: an entry without its right')
                    if not x.get('why'): sys.exit(f'{role} {kind} {x.get("is")}: an entry without a reason')
    roles = [r for r in S if r != 'every role']
    def allowed(role):
        A = {}
        for part in (J['every service'], S):
            for r in ('every role', role):
                for kind, l in part.get(r, {}).items(): A.setdefault(kind, []).extend(x['is'] for x in l)
        return A
def show(k): return subprocess.run(['systemctl', 'show', '-p', k, '--value', unit], capture_output=True, text=True).stdout.strip()
cg = show('ControlGroup')
def members(): return [int(x) for x in (rd('/sys/fs/cgroup' + cg + '/cgroup.procs') or rd('/sys/fs/cgroup/systemd' + cg + '/cgroup.procs')).split()] if cg else []
own = members()
if not own: sys.__stdout__.write('NO PROCESS\n'); sys.exit(2)
filt = show('SystemCallFilter').split(); deny = bool(filt) and filt[0].startswith('~'); fs = {x.lstrip('~').split(':')[0] for x in filt}
calls = [c for c in WATCH if (not filt) or ((c not in fs) if deny else (c in fs))]
sets = {k: show(k) for k in SETTINGS}
if sets['RestrictNamespaces'] == 'yes': calls = [c for c in calls if c not in ('setns', 'unshare')]    # allowed as a call, refused for each kind of name space
procs = {int(p): status(p) for p in os.listdir('/proc') if p.isdigit()}
def ours(p):    # also a process of the service that started a moment ago; one that has ended since the list was made is nobody's
    c = rd(f'/proc/{p}/cgroup')
    return not c or bool(cg) and any(l.split(':', 2)[2] == cg for l in c.splitlines())
foreign = {p: s for p, s in procs.items() if p not in own and not ours(p) and s['ppid'] != '2' and p != 2 and s['name'] and p != os.getpid()}
main = int(show('MainPID') or 0); verdict = []; missing = []
def kinds_of(pids):
    k = {}
    for p in sorted(pids, key=lambda x: (x != main, x)):
        s = procs.get(p) or status(p)
        try: key = (p == main, s['uid'], s['gid'], tuple(s['uids']), tuple(s['gids']), tuple(s['groups']), s['prm'], s['bnd'], s['nnp'], s['sec'], os.readlink(f'/proc/{p}/root'), *(os.readlink(f'/proc/{p}/ns/{n}') for n in ('mnt', 'net', 'ipc', 'uts', 'user', 'pid', 'cgroup')))
        except OSError: continue    # ended; the comparison at the end finds a kind that nobody looked at
        procs[p] = s; k.setdefault(key, []).append(p)
    return k
def settled(pids, odd):    # a child of main is root until it changes its account, for a moment: what still looks odd after a second counts
    k = kinds_of(pids)
    for _ in range(4):
        was = {(x, p) for x, ps in k.items() if odd(x) for p in ps}
        if not was: break
        time.sleep(1); k = kinds_of(members())
        if any(p in k.get(x, []) for x, p in was): break
    return k
seen = settled(own, lambda k: not k[0] and 0 in k[3]); looks = [('main' if k[0] else 'worker', ps, procs[ps[0]]) for k, ps in seen.items()]
# start and stop commands of root live shortly, so nobody sees them here: look once as root with the upper limit
if main in procs and procs[main]['uid'] != 0 and '--no-start' not in sys.argv:
    s = dict(procs[main]); s.update(uid=0, gid=0, uids=[0], gids=[0], groups=[0], prm=s['bnd'], eff=s['bnd'], name='start-command'); looks.append(('start', [main], s))
def ino(q):
    try: x = os.stat(q); return (x.st_dev, x.st_ino)
    except OSError: return None
HOST = {q: ino(q) for q in ('/tmp', '/var/tmp', '/dev/shm')}
def handles(ps):    # open files of EVERY process of this kind, each once; those without a path by type and count
    paths, other = {}, {}
    for p in ps:
        try: names, fl = os.listdir(f'/proc/{p}/fd'), []
        except FileNotFoundError: continue
        for f in names:
            try: fl.append((f, os.readlink(f'/proc/{p}/fd/{f}')))
            except FileNotFoundError: pass    # this one file was closed meanwhile; the others still count
        kind = {}    # read after the list of open files, so that each socket that is still open is in it
        for f, col in (('unix', 6), ('tcp', 9), ('tcp6', 9), ('udp', 9), ('udp6', 9), ('udplite', 9), ('udplite6', 9), ('raw', 9), ('raw6', 9), ('icmp', 9), ('icmp6', 9), ('packet', 8), ('netlink', 9)):
            for l in rd(f'/proc/{p}/net/{f}').splitlines()[1:]:
                l = l.split()
                if len(l) > col: kind[l[col]] = f
        for f, t in fl:
            if t.startswith('/'):
                fl_ = re.search(r'^flags:\s*(\d+)', rd(f'/proc/{p}/fdinfo/{f}'), re.M)
                try: x = os.stat(f'/proc/{p}/fd/{f}')
                except OSError: continue    # closed meanwhile
                how = {0: 'read', 1: 'write'}.get(int(fl_[1], 8) & 3 if fl_ else 2, 'read and write')
                paths.setdefault((t, how, x.st_dev, x.st_ino, x.st_mode, x.st_uid, x.st_gid), []).append((p, f)); continue
            if t.startswith('socket:[') and t[8:-1] not in kind:
                try:
                    if os.readlink(f'/proc/{p}/fd/{f}') != t: continue
                    # a socket without a connection yet, or whose other end has just gone, is in no table: ask the kernel for its type
                    n = os.getxattr(f'/proc/{p}/fd/{f}', 'system.sockprotoname').rstrip(b'\0').decode()
                    n = {'UNIX-STREAM': 'unix', 'PING': 'icmp', 'PINGv6': 'icmp6'}.get(n, n.lower().replace('v6', '6'))
                    if n in ('unix', 'tcp', 'tcp6', 'udp', 'udp6', 'udplite', 'udplite6', 'raw', 'raw6', 'icmp', 'icmp6', 'packet', 'netlink'): kind[t[8:-1]] = n
                except FileNotFoundError: continue    # closed meanwhile
                except OSError: pass    # stays unknown, and so an entry
            n = 'socket ' + kind.get(t[8:-1], 'of an unknown kind') if t.startswith('socket:[') else re.sub(r':?\[?\d+\]?$', '', t)
            other[n] = other.get(n, 0) + 1
    return paths, other
def still(holders, k):    # is one of these still open on the same file?
    for p, f in holders:
        try: x = os.stat(f'/proc/{p}/fd/{f}')
        except OSError: continue
        if (x.st_dev, x.st_ino) == (k[2], k[3]): return True
    return False
def own_right(s, root, ms, k):    # asked as the account, inside the view: could it open this file, in this way, by itself?
    t, how, dev, ino_, mode, uid, gid = k; need = (4 if 'read' in how else 0) | (2 if 'write' in how else 0)
    if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)): return False    # a device or pipe is never "only its own right"
    if root != '/':
        if not t.startswith(root + '/'): return False
        t = t[len(root):]
    if not t.endswith(' (deleted)'):
        x = ino(t); return x == (dev, ino_) and os.access(t, need)
    # the name is gone (a finished upload, a replaced page): the file's own permission, in a folder that the account may enter now
    d = os.path.dirname(t[:-10])
    try: here = os.stat(d).st_dev == dev and os.access(d, os.X_OK)
    except OSError: return False
    if not here: return False
    if need & 2 and os.statvfs(d).f_flag & os.ST_RDONLY: return False
    if s['prm'] >> 1 & 1: return True    # dac_override
    bits = mode >> 6 if uid == s['uid'] else mode >> 3 if gid == s['gid'] or gid in s['groups'] else mode
    return bits & need == need
def look(p, s, op, out):
    mi = rd(f'/proc/{p}/mountinfo'); un = rd(f'/proc/{p}/net/unix'); R = {}
    R['same as the system'] = [n for n in ('cgroup', 'ipc', 'mnt', 'net', 'pid', 'user', 'uts') if os.readlink(f'/proc/{p}/ns/{n}') == os.readlink(f'/proc/1/ns/{n}')]
    ports = set()
    for f in ('tcp', 'tcp6', 'udp', 'udp6', 'udplite', 'udplite6', 'raw', 'raw6'):
        for l in rd(f'/proc/{p}/net/{f}').splitlines()[1:]:
            l = l.split()
            if l[3] == '0A' or (l[3] == '07' and not f.startswith('tcp')): ports.add((f.rstrip('6'), int(l[1].split(':')[1], 16)))
    R['ports in reach'] = [f'{a} {b}' for a, b in sorted(ports)]
    nm, quiet = set(), 0
    for l in un.splitlines()[1:]:
        l = l.split()
        if len(l) < 8 or not l[7].startswith('@'): continue
        if l[4] == '0002': nm.add(' '.join(l[7:]) + ' (datagram)')
        elif int(l[3], 16) & 0x10000: nm.add(' '.join(l[7:]) + ' (listening)')
        else: quiet += 1
    R['socket names without a path'] = sorted(nm); R['named ends of connections, nobody can connect to them'] = [str(quiet)]
    ms = []
    for l in mi.splitlines():
        a, b = l.split(' - '); a = a.split(); b = b.split(); fl = a[5].split(',')
        ms.append((a[4], b[0], 'rw' if 'rw' in fl and 'rw' in b[2].split(',') else 'ro', 'noexec' if 'noexec' in fl else 'exec', 'nosuid' if 'nosuid' in fl else 'suid', 'nodev' if 'nodev' in fl else 'dev'))
    root = os.readlink(f'/proc/{p}/root'); R['root folder'] = [root]
    if root != '/': ms = [((root + m[0]).rstrip('/'),) + m[1:] for m in ms]
    ms = list({m[0]: m for m in ms}.values())    # of two mounts on one folder, only the last one is in view
    R['mounts'] = ms
    can = 'any account' if s['prm'] >> 7 & 1 else 'none'
    R['can change to'] = [can]; R['rights'] = names(s['prm']); R['upper limit'] = names(s['bnd'])
    R['other processes of an account it has or can take, rights not above its own'] = sorted({f"{t['name']}({t['uid']})" for q, t in foreign.items() if t['prm'] & ~s['prm'] == 0 and (can == 'any account' or t['uid'] == s['uid'])})
    sig = [t for q, t in foreign.items() if s['prm'] >> 5 & 1 or t['uid'] == s['uid']]
    R['processes in reach of a signal'] = [f'{len(sig)} of {len(foreign)}']; R['may send a signal to'] = sorted({f"{t['name']}({acc(t['uid'])})" for t in sig})
    rfd = os.open(f'/proc/{p}/root', os.O_PATH); mfd = os.open(f'/proc/{p}/ns/mnt', os.O_RDONLY); nfd = os.open(f'/proc/{p}/ns/net', os.O_RDONLY)
    for fd in (nfd, mfd):
        if libc.setns(fd, 0): raise OSError(ctypes.get_errno(), 'setns')
    os.fchdir(rfd); os.chroot('.'); os.chdir('/')
    # first half, as root: every name, so that a folder that the account may enter but not list hides nothing
    es, bad, gone = [], [], 0; mp = {m[0] for m in ms}
    real = {m[0] for m in ms if m[1] in ('proc', 'sysfs')}; todo = ['/']
    while todo:
        d = todo.pop()
        if d in ('/proc', '/sys') and d in real: continue    # not hidden: an entry of its own below
        try: l = list(os.scandir(d))
        except FileNotFoundError: gone += 1; continue
        except OSError as x: bad.append(f'{d}: {errno.errorcode.get(x.errno, x.errno)}'); continue
        for e in l:
            try: m = e.stat(follow_symlinks=False).st_mode
            except FileNotFoundError: gone += 1; continue
            except OSError as x: bad.append(f'{e.path}: {errno.errorcode.get(x.errno, x.errno)}'); continue
            es.append((d, e.name, e.path, m))
            if stat.S_ISDIR(m): todo.append(e.path)
    R['could not be listed'] = bad; R['names that went away during the look'] = [str(gone)]; R['kernel folders in view'] = sorted(real & {'/proc', '/sys'})
    # second half, as the account
    os.setgroups(s['groups']); os.setresgid(s['gid'], s['gid'], s['gid']); os.setresuid(s['uid'], s['uid'], s['uid'])
    class H(ctypes.Structure): _fields_ = [('v', ctypes.c_uint32), ('p', ctypes.c_int)]
    class C(ctypes.Structure): _fields_ = [('e', ctypes.c_uint32), ('p', ctypes.c_uint32), ('i', ctypes.c_uint32)]
    if s['uid'] == 0:
        c = (C * 2)(C(s['prm'] & 0xffffffff, s['prm'] & 0xffffffff, 0), C(s['prm'] >> 32, s['prm'] >> 32, 0))
        if libc.capset(ctypes.byref(H(0x20080522, 0)), c): raise OSError(ctypes.get_errno(), 'capset')
    R['open files that give no more than the account has'] = [i for i, k in enumerate(op) if own_right(s, root, ms, k)]
    R['same folder as the system'] = [q for q in HOST if HOST[q] and ino(q) == HOST[q]]
    libc.prctl(38, 1, 0, 0, 0)
    try: pids = [int(x) for x in os.listdir('/proc') if x.isdigit()]
    except OSError: pids = []
    vis = [q for q in pids if q in foreign]; opn = []
    for q in vis:
        try: os.readlink(f'/proc/{q}/root'); opn.append(q)
        except OSError: pass
    R['other processes in view'] = sorted({foreign[q]['name'] for q in vis}); R['of these, root folder readable'] = sorted({foreign[q]['name'] for q in opn})
    W = {'/': os.access('/', os.W_OK | os.X_OK)}; wd = ['/'] if W['/'] else []; wf, xd, so, pi, dev, shut, odd = [], {}, [], [], [], [], []
    for d, n, q, m in es:
        w = W[d]
        if stat.S_ISDIR(m):
            W[q] = os.access(q, os.W_OK | os.X_OK)
            if W[q] and not w: wd.append(q)
        elif stat.S_ISLNK(m): pass    # judged at its goal
        elif (stat.S_ISSOCK(m) or stat.S_ISFIFO(m)) and stat.S_IMODE(m) == 0 and q in mp: shut.append(q)    # systemd's empty stand-in
        elif stat.S_ISSOCK(m): so.append(q + (' (may connect)' if os.access(q, os.W_OK) else ' (no right to connect)'))
        elif stat.S_ISFIFO(m): pi.append(q + (' (may write)' if os.access(q, os.W_OK) else ' (may read)' if os.access(q, os.R_OK) else ' (no right)'))
        elif stat.S_ISREG(m):
            if os.access(q, os.X_OK): xd.setdefault(d, []).append(n)
            if not w and os.access(q, os.W_OK): wf.append(q)
        elif stat.S_ISBLK(m) or stat.S_ISCHR(m): dev.append(q)
        else: odd.append(f'{q} (type {stat.S_IFMT(m):o})')    # never pass over a type that this program does not know
    R['writable folders (topmost)'] = sorted(wd); R['writable files elsewhere'] = sorted(wf); R['socket files'] = sorted(so); R['named pipes'] = sorted(pi); R['sockets and pipes replaced by an empty stand-in'] = sorted(shut); R['devices'] = sorted(dev); R['things of an unknown type'] = sorted(odd)
    R['programs may start in'] = {k: (len(v), sorted(v)) for k, v in sorted(xd.items())}
    pt = lambda q: max((m for m in ms if q == m[0] or q.startswith(m[0].rstrip('/') + '/')), key=lambda m: len(m[0]), default=None)
    R['writable and programs may start'] = [q for q in sorted(wd) + sorted(wf) if (pt((root.rstrip('/') + q) if root != '/' else q) or [0, 0, 0, 'exec'])[3] == 'exec']
    v = {}
    for q in ('/home', '/root', '/run/user', '/var/lib', '/srv', '/opt', '/var/backups', '/var/spool', '/var/cache', '/boot'):
        v[q] = sorted(n for d, n, _, _ in es if d == q) if any(x[2] == q for x in es) else None    # as root listed it: a folder that the account cannot list is not an empty one
    R['names in view'] = v
    out.write(json.dumps(R)); out.flush()
def ask(p, s, op):    # one look in a child, with a time limit: a folder on a dead network never holds the caller
    r, w = os.pipe(); pid = os.fork()
    if pid == 0:
        os.close(r); o = os.fdopen(w, 'w')
        try: look(p, s, op, o)
        except BaseException as x: o.write(json.dumps({'error': repr(x)})); o.flush()
        os._exit(0)
    os.close(w); buf = b''; end = T0 + LIMIT
    while True:
        if not select.select([r], [], [], max(0, end - time.time()))[0]:
            os.kill(pid, signal.SIGKILL); os.waitpid(pid, os.WNOHANG); return {'error': f'no answer in {LIMIT:g} seconds'}
        b = os.read(r, 1 << 16)
        if not b: break
        buf += b
    os.waitpid(pid, 0)
    return json.loads(buf or b'{"error": "empty"}')
print(f'## {unit}: {len(own)} processes, {len(looks)} looks')
outside = {}
for l in re.sub(r'\\\n', ' ', subprocess.run(['systemctl', 'cat', unit], capture_output=True, text=True).stdout).splitlines():
    m = re.match(r'(Exec\w+)=(.*)$', l.strip())
    if m: outside[m[1]] = outside.get(m[1], []) + [m[2].strip()] if m[2].strip() else []
outside = [f'{k}={c}' for k, v in outside.items() for c in v if re.match(r'[-@:!|]*\+', c)]
print('commands of the unit that run outside the lock, as root:', ' || '.join(outside) or 'none')
print('settings:', ' '.join(f'{k}={v.replace(" ", ",") or "(empty)"}' for k, v in sets.items()))
print('calls allowed:', 'all, no filter' if not filt else f'{len(fs)} in the setting' + (' are forbidden' if deny else ''), '| of the list of calls to watch:', ' '.join(calls) or 'none')
def judge_unit(A):
    v = ['no list of calls'] if not filt or deny else ['call ' + c for c in sorted(fs - set(want))]
    v += ['call to watch without a reason ' + c for c in calls if c not in A.get('calls', [])]
    v += ['outside the lock ' + c for c in outside if not any(re.fullmatch(x, c) for x in A.get('outside', []))]
    for e in A['settings']:
        k, x = e.split('='); have = sets[k]
        if k == 'UMask': ok = int(x, 8) & ~int(have or '0', 8) == 0
        elif k in ('SystemCallArchitectures', 'RestrictAddressFamilies'): ok = bool(have) and not have.startswith('~') and set(have.split()) <= set(x.split())
        else: ok = have in x.split('|')
        if not ok: v.append(f'setting {k} is {have or "empty"}, the list says {x}')
    v += [f'setting {k} has no entry' for k in SETTINGS if not any(e.startswith(k + '=') for e in A['settings'])]
    return v
if allowed: verdict += judge_unit(allowed('main'))
done = set()
for role, ps, s in looks:
    R = {'error': 'ended'}; paths, other = handles(ps) if role != 'start' else ({}, {}); op = list(paths)
    for p in ps[:5]:    # a process can end during the look; one of the same kind will do
        R = ask(p, s, op)
        if 'error' not in R or 'No such' not in R['error']: break
    print(f"\n# {role} process {s['name']}, {len(ps) if role != 'start' else 1} alike: account {acc(s['uid'])} ({s['uid']}:{s['gid']}) groups {[grpn(g) for g in s['groups']]}, may not gain rights: {s['nnp']}, filter mode: {s['sec']}")
    if 'error' in R: print('ERROR', R['error']); missing.append(f'{role} {s["name"]}: {R["error"]}'); continue
    done.add(role)
    mine = set(R.pop('open files that give no more than the account has')); f_ = lambda k: f'{k[0]} (open to {k[1]})'
    over = [k for i, k in enumerate(op) if i not in mine]; files = sorted({f_(k) for k in over if still(paths[k], k)}); over = sorted({f_(k) for k in over} - set(files))
    print('open files, no more than the account may do itself:', ' | '.join(sorted({f_(op[i]) for i in mine})) or 'none'); print('open files that give more:', ' | '.join(files) or 'none'); print('closed again during the look:', ' | '.join(over) or 'none'); print('open files without a path, all alike:', ' | '.join(f'{k}: {v}' for k, v in sorted(other.items())) or 'none')
    print('mounts:')
    for m in R['mounts']: print('   ', *m)
    for k, v in R.items():
        if k == 'mounts': continue
        if isinstance(v, dict): print(k + ':'); [print('   ', a, b if b is None or not isinstance(b, (list, tuple)) else (str(b[0]) + ': ' + ' '.join(b[1]) if b and isinstance(b[0], int) else ' '.join(b))) for a, b in v.items()]
        else: print(k + ':', ' | '.join(map(str, v)) or 'none')
    missing += [f'{role} {s["name"]}: could not list {q}' for q in R['could not be listed']]
    if allowed:
        A = allowed(role); hit = lambda q, *ks: any(re.fullmatch(x, q) for k in ks for x in A.get(k, [])); less = lambda q: q.replace('(no right to connect)', '(may connect)'); t = f'{role} {s["name"]}({acc(s["uid"])}): '; add = lambda word, l, *ks: verdict.extend(t + word + ' ' + q for q in l if not hit(q, *ks))
        add('account', [acc(u) for u in s['uids']], 'account'); add('group', [grpn(g) for g in sorted({*s['gids'], *s['groups']})], 'groups')
        if role == 'worker' and 0 in s['uids']: verdict.append(t + 'a worker as root')
        add('right', R['rights'], 'rights'); add('upper limit', R['upper limit'], 'limit')
        if s['nnp'] != '1' or s['sec'] != '2': verdict.append(t + 'no filter or may gain rights')
        add('rw mount', [m[0] for m in R['mounts'] if m[2] == 'rw'], 'rwmount'); add('program mount', [m[0] for m in R['mounts'] if m[3] == 'exec'], 'exec')
        add('program', [d.rstrip('/') + '/' + f for d, (n_, l) in R['programs may start in'].items() for f in l], 'programs')
        add('writable folder', R['writable folders (topmost)'], 'rw'); add('writable file', R['writable files elsewhere'], 'rwfiles'); add('writable and startable', R['writable and programs may start'])
        verdict.extend(t + 'socket ' + q for q in R['socket files'] if not hit(q, 'sockets') and not hit(less(q), 'sockets'));    # with its right: less than the list allows is clean
        add('pipe', R['named pipes'], 'pipes'); add('unknown type', R['things of an unknown type'])
        add('socket name', R['socket names without a path'], 'names'); add('port', R['ports in reach'], 'ports')
        add('process in view', R['other processes in view'], 'processes'); add('kernel folder in view', R['kernel folders in view']); add('device', R['devices'], 'devices')
        add('open file', files, 'files'); add('open without a path', list(other), 'handles'); add('may signal', R['may send a signal to'], 'signals')
        add('shares with the system', R['same folder as the system'] + R['same as the system'], 'shares')
        for q in ('/home', '/root', '/run/user'):
            if R['names in view'][q]: verdict.append(t + 'in view ' + q)
        add('in view /var/lib/', R['names in view']['/var/lib'] or [], 'varlib')
# a kind of process that came up during the look, or a role of the list that did not run
old = {k[1:] for k in seen}
for k, ps in settled(members(), lambda k: k[1:] not in old).items():
    if k[1:] not in old: missing.append(f'a new kind of process came up during the look: {procs[ps[0]]["name"]}({acc(k[1])})')
if allowed: missing += [f'role {r} was not seen' for r in roles if r not in done and not (r == 'start' and procs[main]['uid'] == 0)]
# processes that came or went during the look: start again while there is time, at most eight times
if missing and TRY < 8 and time.time() - T0 + 5 < LIMIT:
    time.sleep(1); os.execv(sys.executable, [sys.executable, '-I', sys.argv[0], *[a for a in sys.argv[1:] if not a.startswith(('--t0=', '--try='))], f'--t0={T0}', f'--try={TRY + 1}'])
print(f'\nlook took {time.time() - T0:.2f} s, try {TRY}')
if allowed:
    if missing: word = 'NOT COMPLETE' + (f', and NOT ON THE LIST: {len(verdict)}' if verdict else '')
    else: word = 'ALL ON THE LIST' if not verdict else f'NOT ON THE LIST: {len(verdict)}'
    print('RESULT', unit, word); [print('  ?', v) for v in missing]; [print('  !', v) for v in verdict]
sys.__stdout__.write(sys.stdout.getvalue()); sys.__stdout__.flush()
sys.exit(3 if missing else 1 if verdict else 0)
