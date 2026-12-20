#!/usr/bin/env python3
"""XDPGuard - gestion des maps BPF via bpftool (stats, listes, ports, bans, config).

Contrat : code 0 = succes ; sinon code != 0 et message lisible sur la
derniere ligne de stderr. Avec --json, uniquement du JSON sur stdout.
"""
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time

PIN = "/sys/fs/bpf/xdpguard"
MAPS = PIN + "/maps"
CONF_DIR = "/etc/xdpguard"
PORTS_CONF = CONF_DIR + "/ports.conf"

CFG = {"mode": 0, "pps": 1, "syn": 2, "udp": 3, "icmp": 4, "amp": 5,
       "ban_sec": 6, "drop_frag": 7}
STATS = ["pass", "whitelist", "blacklist", "banned", "rate", "syn", "udp",
         "icmp", "amp", "tcpflags", "frag", "malformed", "port_block",
         "port_limit"]
PROTOS = {"tcp": 6, "udp": 17}
PROTO_NAMES = {6: "tcp", 17: "udp"}
ACTIONS = {"allow": 1, "block": 2, "limit": 3}
ACTION_NAMES = {v: k for k, v in ACTIONS.items()}


def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)


def out_json(obj):
    print(json.dumps(obj))


def loaded():
    return os.path.exists(os.path.join(PIN, "prog"))


def bpftool(*args, js=False, check=True):
    cmd = ["bpftool"] + (["-j"] if js else []) + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        if check:
            lines = (r.stderr or r.stdout).strip().splitlines()
            die("bpftool: " + (lines[-1] if lines else "echec"))
        return None
    if js:
        return json.loads(r.stdout) if r.stdout.strip() else []
    return r.stdout


def bl(bs):
    return [str(x) for x in bs]


def u16(n):
    return bl(int(n).to_bytes(2, "little"))


def u32(n):
    return bl(int(n).to_bytes(4, "little"))


def u64(n):
    return bl(int(n).to_bytes(8, "little"))


def raw(v):
    """Convertit une valeur JSON bpftool (liste hex ou entier) en bytes."""
    if isinstance(v, list):
        return bytes(int(x, 16) if isinstance(x, str) else int(x) for x in v)
    if isinstance(v, int):
        return v.to_bytes(8, "little")
    if isinstance(v, str):
        return int(v, 0).to_bytes(8, "little")
    raise ValueError(v)


def toint(v):
    return int.from_bytes(raw(v), "little")


def mpath(name):
    p = os.path.join(MAPS, name)
    if not os.path.exists(p):
        die("XDPGuard n'est pas charge (lancer: xdpguard start)")
    return p


def dump(name):
    return bpftool("map", "dump", "pinned", mpath(name), js=True) or []


def run_batch(lines):
    if not lines:
        return
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".batch") as t:
        t.write("\n".join(lines) + "\n")
        tmp = t.name
    try:
        bpftool("batch", "file", tmp)
    finally:
        os.unlink(tmp)


def parse_uint(v, what):
    try:
        n = int(v)
    except (TypeError, ValueError):
        die("%s invalide: %s (entier attendu)" % (what, v))
    if n < 0:
        die("%s invalide: %s (doit etre >= 0)" % (what, v))
    return n


# ---------- config ----------
def cfg_set(name, value):
    if name not in CFG:
        die("parametre inconnu: %s (attendu: %s)" % (name, "|".join(CFG)))
    v = parse_uint(value, name)
    if name == "mode" and v not in (0, 1, 2):
        die("mode invalide: %s (0=off, 1=actif, 2=surveillance)" % value)
    if loaded():
        bpftool("map", "update", "pinned", mpath("cfg"), "key", *u32(CFG[name]),
                "value", *u64(v))


def cfg_read():
    vals = {}
    for e in dump("cfg"):
        vals[toint(e["key"])] = toint(e["value"])
    return {name: vals.get(idx, 0) for name, idx in CFG.items()}


def cfg_show(js):
    c = cfg_read()
    if js:
        out_json(c)
    else:
        for k, v in c.items():
            print("%-10s %s" % (k, v))


# ---------- listes CIDR ----------
def norm_cidr(cidr):
    try:
        return ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        die("adresse/CIDR invalide: " + cidr)


def lpm_key(cidr):
    net = norm_cidr(cidr)
    return net.version, u32(net.prefixlen) + bl(net.network_address.packed)


def lpm(op, kind, cidr):
    ver, key = lpm_key(cidr)
    if not loaded():
        return
    p = mpath("%s_v%d" % (kind, ver))
    if op == "add":
        bpftool("map", "update", "pinned", p, "key", *key, "value", "1")
    else:
        bpftool("map", "delete", "pinned", p, "key", *key, check=False)


def read_list_file(path):
    res = []
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line:
                    res.append(line)
    return res


def lpm_load(kind, path):
    lines = []
    for c in read_list_file(path):
        ver, key = lpm_key(c)
        lines.append("map update pinned %s key %s value 1" % (
            mpath("%s_v%d" % (kind, ver)), " ".join(key)))
    run_batch(lines)
    if lines:
        print("  %d entree(s) chargee(s) dans %s" % (len(lines), kind))


def lpm_list(kind, js):
    res = []
    if loaded():
        for ver in (4, 6):
            for e in dump("%s_v%d" % (kind, ver)):
                k = raw(e["key"])
                plen = int.from_bytes(k[:4], "little")
                addr = ipaddress.ip_address(k[4:4 + (4 if ver == 4 else 16)])
                res.append("%s/%d" % (addr, plen))
    else:
        res = [str(norm_cidr(c)) for c in
               read_list_file(os.path.join(CONF_DIR, kind + ".txt"))]
    if js:
        out_json(res)
    else:
        print("\n".join(res))


# ---------- regles par port ----------
def port_key(port, proto):
    return u16(port) + [str(proto), "0"]


def port_val(action, pps):
    return [str(action), "0", "0", "0"] + u32(pps)


def read_ports():
    """Lit ports.conf -> dict {(port, 'tcp'|'udp'): (action, pps)}"""
    rules = {}
    if not os.path.exists(PORTS_CONF):
        return rules
    with open(PORTS_CONF) as f:
        for line in f:
            parts = line.split("#", 1)[0].split()
            if len(parts) < 3:
                continue
            try:
                port = int(parts[0])
                pps = int(parts[3]) if len(parts) > 3 else 0
            except ValueError:
                continue
            if parts[1] in PROTOS and parts[2] in ACTIONS:
                rules[(port, parts[1])] = (parts[2], pps)
    return rules


def write_ports(rules):
    os.makedirs(CONF_DIR, exist_ok=True)
    tmp = PORTS_CONF + ".tmp"
    with open(tmp, "w") as f:
        f.write("# XDPGuard - regles par port de destination : <port> <tcp|udp> <allow|block|limit> [pps]\n")
        for (port, proto), (action, pps) in sorted(rules.items()):
            if action == "limit":
                f.write("%d %s %s %d\n" % (port, proto, action, pps))
            else:
                f.write("%d %s %s\n" % (port, proto, action))
    os.replace(tmp, PORTS_CONF)


def parse_port_args(port, proto):
    p = parse_uint(port, "port")
    if not 1 <= p <= 65535:
        die("port invalide: %s (1-65535)" % port)
    if proto == "all":
        protos = ["tcp", "udp"]
    elif proto in PROTOS:
        protos = [proto]
    else:
        die("protocole invalide: %s (tcp|udp|all)" % proto)
    return p, protos


def port_set(port, proto, action, pps=None):
    p, protos = parse_port_args(port, proto)
    if action not in ACTIONS:
        die("action invalide: %s (allow|block|limit)" % action)
    if action == "limit":
        if pps is None:
            die("pps obligatoire pour l'action limit")
        n = parse_uint(pps, "pps")
        if n < 1:
            die("pps doit etre >= 1 pour l'action limit")
    else:
        n = 0
    rules = read_ports()
    for pr in protos:
        rules[(p, pr)] = (action, n)
        if loaded():
            bpftool("map", "update", "pinned", mpath("ports"),
                    "key", *port_key(p, PROTOS[pr]),
                    "value", *port_val(ACTIONS[action], n))
    write_ports(rules)


def port_del(port, proto):
    p, protos = parse_port_args(port, proto)
    rules = read_ports()
    for pr in protos:
        rules.pop((p, pr), None)
        if loaded():
            bpftool("map", "delete", "pinned", mpath("ports"),
                    "key", *port_key(p, PROTOS[pr]), check=False)
    write_ports(rules)


def port_list(js):
    res = [{"port": port, "proto": proto, "action": a, "pps": pps}
           for (port, proto), (a, pps) in sorted(read_ports().items())]
    if js:
        out_json(res)
    else:
        for r in res:
            print("%5d %-3s %-5s %s" % (r["port"], r["proto"], r["action"],
                                        r["pps"] if r["action"] == "limit" else ""))


def port_load():
    lines = []
    for (port, proto), (action, pps) in read_ports().items():
        lines.append("map update pinned %s key %s value %s" % (
            mpath("ports"), " ".join(port_key(port, PROTOS[proto])),
            " ".join(port_val(ACTIONS[action], pps))))
    run_batch(lines)
    if lines:
        print("  %d regle(s) de port chargee(s)" % len(lines))


# ---------- bans ----------
def ban_key(ip):
    try:
        a = ipaddress.ip_address(ip.split("/")[0])
    except ValueError:
        die("IP invalide: " + ip)
    if a.version == 4:
        return "ban_v4", bl(a.packed)
    return "ban_v6", bl(a.packed[:8])


def ban(ip, secs):
    m, k = ban_key(ip)
    s = parse_uint(secs, "duree")
    exp = time.monotonic_ns() + s * 1000000000
    bpftool("map", "update", "pinned", mpath(m), "key", *k, "value", *u64(exp))


def unban(ip):
    m, k = ban_key(ip)
    if loaded():
        bpftool("map", "delete", "pinned", mpath(m), "key", *k, check=False)


def bans(js):
    res = []
    if loaded():
        now = time.monotonic_ns()
        for m in ("ban_v4", "ban_v6"):
            for e in dump(m):
                k = raw(e["key"])
                left = int((toint(e["value"]) - now) / 1e9)
                if left <= 0:
                    continue
                if m == "ban_v4":
                    ip = str(ipaddress.ip_address(k[:4]))
                else:
                    ip = str(ipaddress.ip_address(k[:8] + b"\0" * 8)) + "/64"
                res.append({"ip": ip, "expires_in": left})
    if js:
        out_json(res)
    elif not res:
        print("Aucun ban actif.")
    else:
        for r in res:
            print("%-45s expire dans %4ds" % (r["ip"], r["expires_in"]))


# ---------- stats ----------
def read_stats():
    out = [0] * len(STATS)
    if not loaded():
        return out
    for e in dump("stats"):
        idx = toint(e["key"])
        if idx >= len(out):
            continue
        out[idx] = sum(toint(c["value"]) for c in e.get("values", []))
    return out


def fmt(n):
    for unit in ("", "K", "M", "G"):
        if abs(n) < 1000:
            return ("%.1f%s" % (n, unit)) if unit else str(int(n))
        n /= 1000.0
    return "%.1fT" % n


def stats(watch, js):
    if js:
        out_json(dict(zip(STATS, read_stats())))
        return
    if not watch:
        s = read_stats()
        for name, v in zip(STATS, s):
            print("%-10s %15d" % (name, v))
        print("%-10s %15d" % ("DROP total", sum(s[2:])))
        return
    prev = read_stats()
    t0 = time.time()
    try:
        while True:
            time.sleep(1)
            cur = read_stats()
            t1 = time.time()
            dt = t1 - t0
            print("\033[2J\033[H", end="")
            print("XDPGuard - temps reel (Ctrl+C pour quitter)\n")
            print("%-10s %12s %15s" % ("compteur", "paquets/s", "total"))
            for i, name in enumerate(STATS):
                print("%-10s %12s %15d" % (name, fmt((cur[i] - prev[i]) / dt), cur[i]))
            dp = sum(cur[2:]) - sum(prev[2:])
            print("\n%-10s %12s %15d" % ("DROP", fmt(dp / dt), sum(cur[2:])))
            prev, t0 = cur, t1
    except KeyboardInterrupt:
        print()


def main(argv):
    js = "--json" in argv
    a = [x for x in argv if x not in ("--json", "-w", "--watch")]
    watch = "-w" in argv or "--watch" in argv
    if not a:
        die("commande manquante")
    c, n = a[0], len(a)
    if c == "cfg-set" and n == 3:
        cfg_set(a[1], a[2])
    elif c == "cfg-show":
        cfg_show(js)
    elif c == "cidr-norm" and n == 2:
        print(norm_cidr(a[1]))
    elif c in ("lpm-add", "lpm-del") and n == 3 and a[1] in ("whitelist", "blacklist"):
        lpm(c[4:], a[1], a[2])
    elif c == "lpm-load" and n == 3:
        lpm_load(a[1], a[2])
    elif c == "lpm-list" and n == 2 and a[1] in ("whitelist", "blacklist"):
        lpm_list(a[1], js)
    elif c == "port-set" and n in (4, 5):
        port_set(a[1], a[2], a[3], a[4] if n == 5 else None)
    elif c == "port-del" and n == 3:
        port_del(a[1], a[2])
    elif c == "port-list":
        port_list(js)
    elif c == "port-load":
        port_load()
    elif c == "ban" and n in (2, 3):
        ban(a[1], a[2] if n == 3 else 3600)
    elif c == "unban" and n == 2:
        unban(a[1])
    elif c == "bans":
        bans(js)
    elif c == "stats":
        stats(watch, js)
    else:
        die("usage invalide: " + " ".join(argv))


if __name__ == "__main__":
    main(sys.argv[1:])
