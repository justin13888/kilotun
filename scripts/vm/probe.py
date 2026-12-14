"""Inside a stress VM, as root: what scripts/vm/soak.py samples and scans.

No secret leaves the VM: a PSK goes out only as a short hash, and the scans report counts. The
PSKs seen are kept in /run, a tmpfs, for the journal scan; the VM is thrown away after the run.

    probe.py sample PEER_TUNNEL_IP   one JSON line: the daemon, its health, the PSK, a ping
    probe.py secrets                  JSON: key material found in the journal, by kind
    probe.py crashes                  JSON: how the daemon's processes ended, over every boot
    probe.py inject-psk               sets a random PSK by hand, to prove the checks catch it
"""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys

IFACE = "wg0"
KEYS = "/etc/kilotun/private"
SEEN = "/run/kt-stress/psks"
HEADER = 9  # "kilotun1" and the kind byte (docs/spec/keys.md)


def run(*cmd, timeout=10):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""


def psks():
    """The PSK of each WireGuard peer, as wg prints it, or a marker for no interface or peer."""
    code, out = run("wg", "show", IFACE, "preshared-keys")
    if code != 0:
        return "noif", []
    keys = [line.split("\t")[1] for line in out.splitlines() if "\t" in line]
    return ("nopeer", []) if not keys else ("ok", keys)


def remember(keys):
    os.makedirs(os.path.dirname(SEEN), mode=0o700, exist_ok=True)
    known = set()
    if os.path.exists(SEEN):
        with open(SEEN) as f:
            known = set(f.read().split())
    new = [k for k in keys if k != "(none)" and k not in known]
    if new:
        fd = os.open(SEEN, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write("".join(k + "\n" for k in new))


def daemon():
    code, out = run("systemctl", "show", "kilotun", "-p", "MainPID,ActiveState,NRestarts")
    props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    pid = int(props.get("MainPID", "0") or 0)
    d = {"active": props.get("ActiveState"), "pid": pid, "nrestarts": props.get("NRestarts")}
    if pid:
        try:
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        d["rss_kb"] = int(line.split()[1])
                    elif line.startswith("VmLck:"):
                        d["lck_kb"] = int(line.split()[1])
            d["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
        except OSError:
            pass
    return d


def health():
    code, out = run("kilotun", "health", timeout=5)
    if code != 0:
        return None
    try:
        h = json.loads(out)
    except ValueError:
        return None
    p = h["peers"][0] if h.get("peers") else {}
    keep = ("dark", "epoch", "epoch_id", "recoveries", "recovery", "exchanges", "exchanges_failed")
    return {**{k: p.get(k) for k in keep}, "nts_quorum": h.get("nts", {}).get("quorum")}


def sample(peer_ip):
    # The daemon is single-threaded and serves health between events, so a health reading
    # bracketed by two equal PSK readings matches the PSK it shows.
    for _ in range(3):
        state1, keys1 = psks()
        h = health()
        state2, keys2 = psks()
        if (state1, keys1) == (state2, keys2):
            break
    else:
        h = None  # changing too fast to pair; this sample says nothing about agreement
    if state2 == "ok":
        remember(keys2)
        key = keys2[0]
        psk = "none" if key == "(none)" else hashlib.sha256(key.encode()).hexdigest()[:12]
    else:
        psk = state2
    ping = run("ping", "-c", "1", "-W", "1", peer_ip, timeout=3)[0] == 0
    with open("/proc/sys/kernel/random/boot_id") as f:
        boot = f.read().strip()
    out = {"psk": psk, "health": h, "ping": ping, "boot": boot, **daemon()}
    print(json.dumps(out))


def secret_patterns():
    """Every rendering of key material a log line could carry, by kind, as a map per encoding,
    and how many PSKs it covers."""
    secrets = {}
    for name in ("mlkem.key", "mceliece.key"):
        with open(os.path.join(KEYS, name), "rb") as f:
            secrets[name] = f.read()[HEADER:]
    with open(os.path.join(KEYS, "wireguard.key")) as f:
        secrets["wireguard.key"] = base64.b64decode(f.read().strip())
    if os.path.exists(SEEN):
        with open(SEEN) as f:
            for i, k in enumerate(f.read().split()):
                secrets[f"psk{i}"] = base64.b64decode(k)
    hex_windows, b64_windows = {}, {}
    for kind, raw in secrets.items():
        h = raw.hex()
        # Any 12 secret bytes in hex, starting at any byte.
        for i in range(0, len(h) - 24 + 1, 2):
            hex_windows[h[i : i + 24]] = kind
        # Any base64 rendering of 12 or more secret bytes contains one of these 16-character
        # windows, whichever byte it starts at.
        for shift in range(3):
            b = base64.b64encode(raw[shift:]).decode()
            for i in range(0, len(b) - 16 + 1, 4):
                b64_windows[b[i : i + 16]] = kind
    return hex_windows, b64_windows, sum(1 for k in secrets if k.startswith("psk"))


def secrets():
    hex_windows, b64_windows, psk_count = secret_patterns()
    code, text = run("journalctl", "--no-pager", "-o", "short-iso", timeout=300)
    found = {}
    for m in re.finditer(r"[0-9a-fA-F]{24,}", text):
        run_ = m.group().lower()
        for i in range(len(run_) - 24 + 1):
            kind = hex_windows.get(run_[i : i + 24])
            if kind:
                found[kind] = found.get(kind, 0) + 1
                break
    for m in re.finditer(r"[A-Za-z0-9+/]{16,}", text):
        run_ = m.group()
        for i in range(len(run_) - 16 + 1):
            kind = b64_windows.get(run_[i : i + 16])
            if kind:
                found[kind] = found.get(kind, 0) + 1
                break
    kinds = sorted({k if not k.startswith("psk") else "psk" for k in found})
    print(json.dumps({"journal_bytes": len(text), "hits": sum(found.values()), "kinds": kinds,
                      "psks": psk_count}))


def crashes():
    code, text = run("journalctl", "--no-pager", "-o", "cat", "-u", "kilotun", timeout=120)
    ends = re.findall(r"Main process exited, code=(\w+), status=([^\s]+)", text)
    out = {"killed_9": 0, "other_ends": []}
    for code_, status in ends:
        if code_ == "killed" and status.startswith("9/"):
            out["killed_9"] += 1
        elif not (code_ == "exited" and status.startswith("0/")):
            out["other_ends"].append(f"{code_} {status}")
    out["panics"] = len(re.findall(r"panicked|core.dump|Aborted|SIGABRT", text))
    out["errors"] = len(re.findall(r"level=error", text))
    print(json.dumps(out))


def inject_psk():
    code, out = run("wg", "show", IFACE, "peers")
    peer = out.split()[0]
    key = base64.b64encode(os.urandom(32)).decode()
    p = subprocess.run(["wg", "set", IFACE, "peer", peer, "preshared-key", "/dev/stdin"],
                       input=key, text=True)
    print(json.dumps({"injected": p.returncode == 0}))


def main():
    cmd = sys.argv[1]
    if cmd == "sample":
        sample(sys.argv[2])
    elif cmd == "secrets":
        secrets()
    elif cmd == "crashes":
        crashes()
    elif cmd == "inject-psk":
        inject_psk()
    else:
        sys.exit(f"unknown command {cmd}")


if __name__ == "__main__":
    main()
