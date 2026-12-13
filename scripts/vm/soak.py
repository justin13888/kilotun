"""The stress loop scripts/vm-stress.sh runs once both VMs have kilotun installed.

It injects faults from a seeded schedule, every fault kind once per shuffled cycle, and checks
throughout, failing at the first broken invariant with what led to it:

- no WireGuard peer ever has no PSK;
- whenever both ends report the same epoch and neither is dark, they hold the same PSK, but for
  the initiator's fallback, which lasts at most FALLBACK_WAIT;
- after each fault clears, pings cross the tunnel both ways within the recovery bound;
- a daemon ends only when the schedule kills it or its VM reboots, and never by a panic;
- no key material reaches either journal;
- neither daemon's resident memory nor open descriptors trend upward.

    soak.py RUN_DIR/soak.json
"""

import json
import os
import random
import subprocess
import sys
import threading
import time

TICK = 2.0
MISMATCH_LIMIT = 20  # FALLBACK_WAIT is 15 s (docs/spec/state-machine.md)
# Past the bound, a sample every TICK and a restart's RestartSec of 5 s.
SLACK = 10
SCAN_EVERY = 1800
# The host itself may briefly run out of processes or threads (other users' load); that says
# nothing about kilotun, so the soak waits it out, up to this long, before failing.
HOST_WAIT = 600


def host_retry(fn):
    end = time.time() + HOST_WAIT
    while True:
        try:
            return fn()
        except (BlockingIOError, RuntimeError) as e:
            # RuntimeError is threading's "can't start new thread"; BlockingIOError is fork's EAGAIN.
            if isinstance(e, RuntimeError) and "thread" not in str(e):
                raise
            if time.time() > end:
                raise Failed(f"the host couldn't start a process or thread for {HOST_WAIT} s: {e}")
            print(f"{time.strftime('%H:%M:%S')} host busy: {e}", file=sys.stderr, flush=True)
            time.sleep(5)


class Failed(Exception):
    pass


class Soak:
    def __init__(self, cfg):
        self.cfg = cfg
        self.run_dir = cfg["run"]
        self.rng = random.Random(cfg["seed"])
        self.vms = cfg["vms"]
        self.samples = open(os.path.join(self.run_dir, "samples.jsonl"), "a")
        self.events = open(os.path.join(self.run_dir, "events.jsonl"), "a")
        self.last = {}
        self.pids = {}  # vm -> (boot, pid)
        self.expect_restart = {v: 0 for v in self.vms}
        self.kills = {v: 0 for v in self.vms}
        self.reboots = {v: 0 for v in self.vms}
        self.mismatch_since = None
        self.recoveries = []
        self.faults = []
        self.ticks = 0
        self.ping_ok = self.ping_all = 0
        self.last_scan = time.time()
        self.scans = []
        self.ssh_error = {}

    # --- plumbing -------------------------------------------------------------------------

    def ssh(self, vm, cmd, timeout=20, check=False):
        v = self.vms[vm]
        args = ["ssh", "-i", self.cfg["ssh_key"], "-p", str(v["ssh_port"]),
                "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5", "-o", "BatchMode=yes",
                # %C keeps the socket's path short: a Unix socket's is limited to 108 bytes.
                "-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/kt-ssh-%C",
                "-o", "ControlPersist=120", "-o", "ServerAliveInterval=5",
                "root@127.0.0.1", cmd]
        try:
            p = host_retry(lambda: subprocess.run(args, capture_output=True, text=True,
                                                  timeout=timeout))
        except subprocess.TimeoutExpired:
            self.ssh_error[vm] = "timed out"
            if check:
                raise Failed(f"{vm}: `{cmd}` timed out")
            return None
        if check and p.returncode != 0:
            raise Failed(f"{vm}: `{cmd}` failed: {p.stderr.strip()}")
        self.ssh_error[vm] = p.stderr.strip()[-300:] if p.returncode else ""
        return p.stdout if p.returncode == 0 else None

    def log(self, event, **kw):
        rec = {"t": round(time.time(), 1), "event": event, **kw}
        self.events.write(json.dumps(rec) + "\n")
        self.events.flush()
        detail = " ".join(f"{k}={v}" for k, v in kw.items())
        print(f"{time.strftime('%H:%M:%S')} {event} {detail}", flush=True)

    def control(self, **c):
        path = self.cfg["control"]
        with open(path + ".tmp", "w") as f:
            json.dump(c, f)
        os.replace(path + ".tmp", path)
        self.log("link", **c) if c else self.log("link", clear=True)

    # --- sampling and the invariants ------------------------------------------------------

    def probe(self, vm, out):
        raw = self.ssh(vm, f"kt-probe sample {self.vms[vm]['peer_ip']}", timeout=15)
        try:
            out[vm] = json.loads(raw) if raw else None
        except ValueError:
            out[vm] = None

    def tick(self):
        t = time.time()
        got = {}
        threads = [threading.Thread(target=self.probe, args=(vm, got)) for vm in self.vms]
        for th in threads:
            host_retry(th.start)
        for th in threads:
            th.join()
        self.ticks += 1
        for vm in self.vms:
            s = got.get(vm)
            down = {"down": True, "error": self.ssh_error.get(vm, "")}
            self.samples.write(json.dumps({"t": round(t, 1), "vm": vm, **(s or down)}) + "\n")
            self.last[vm] = s
            if s:
                self.check_one(vm, s)
        self.samples.flush()
        self.check_pair(t)
        # A VM that is rebooting can't be scanned; the scan waits until both answer.
        if time.time() - self.last_scan > SCAN_EVERY and all(got.get(v) for v in self.vms):
            self.scan_all("periodic")
        elapsed = time.time() - t
        if elapsed < TICK:
            time.sleep(TICK - elapsed)

    def check_one(self, vm, s):
        if s["psk"] == "none":
            raise Failed(f"{vm}: a WireGuard peer has no PSK: {s}")
        if s.get("active") == "active" and s.get("pid"):
            key = (s["boot"], s["pid"])
            prev = self.pids.get(vm)
            if prev and prev[0] == s["boot"] and prev[1] != s["pid"]:
                if self.expect_restart[vm] <= 0:
                    raise Failed(f"{vm}: the daemon restarted without a fault: {prev[1]} -> {s['pid']}")
                self.expect_restart[vm] -= 1
            self.pids[vm] = key
        if s.get("health") is not None:
            self.ping_all += 1
            self.ping_ok += s["ping"]

    def check_pair(self, t):
        a, b = (self.last.get(vm) for vm in self.vms)
        if not (a and b and a.get("health") and b.get("health")):
            return
        ha, hb = a["health"], b["health"]
        comparable = (not ha["dark"] and not hb["dark"] and ha["epoch_id"]
                      and ha["epoch_id"] == hb["epoch_id"])
        if not comparable:
            return
        if a["psk"] == b["psk"]:
            self.mismatch_since = None
            return
        self.mismatch_since = self.mismatch_since or t
        if t - self.mismatch_since >= MISMATCH_LIMIT:
            raise Failed(f"both ends report epoch {ha['epoch_id']} but hold different PSKs "
                         f"for {t - self.mismatch_since:.0f} s: {a['psk']} vs {b['psk']}")

    def both_ping(self):
        return all(self.last.get(vm) and self.last[vm]["ping"] for vm in self.vms)

    def wait_up(self, since, fault, record=True):
        """Ticks until pings cross the tunnel both ways; fails past the recovery bound."""
        limit = self.cfg["bound_s"] + SLACK
        while True:
            self.tick()
            if self.both_ping():
                took = round(time.time() - since, 1)
                if record:
                    self.recoveries.append({"fault": fault, "s": took})
                    self.log("recovered", fault=fault, seconds=took)
                return took
            if time.time() - since > limit:
                raise Failed(f"no tunnel {limit} s after {fault} cleared; last samples: "
                             f"{json.dumps(self.last)}; ssh: {json.dumps(self.ssh_error)}")

    def hold(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            self.tick()

    def wait_ssh(self, vm, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if self.ssh(vm, "true", timeout=8) is not None:
                return
            self.tick()
        raise Failed(f"{vm}: no SSH {seconds} s after reboot")

    def wait_active(self, vm, seconds):
        end = time.time() + seconds
        while time.time() < end:
            self.tick()
            s = self.last.get(vm)
            if s and s.get("health") is not None:
                return time.time()
        raise Failed(f"{vm}: the daemon isn't serving health {seconds} s after its restart")

    def scan(self, vm, why):
        raw = self.ssh(vm, "kt-probe secrets", timeout=600)
        res = json.loads(raw) if raw else None
        if res is None:
            raise Failed(f"{vm}: the secret scan didn't run")
        self.scans.append({"vm": vm, "why": why, **res})
        self.log("scan", vm=vm, why=why, hits=res["hits"], psks=res["psks"],
                 journal_kb=res["journal_bytes"] // 1024)
        if res["hits"]:
            raise Failed(f"{vm}: key material in the journal: {res['kinds']}")

    def scan_all(self, why):
        self.last_scan = time.time()
        for vm in self.vms:
            self.scan(vm, why)

    # --- faults ---------------------------------------------------------------------------

    def other(self, vm):
        return next(v for v in self.vms if v != vm)

    def pick_vm(self):
        return self.cfg.get("target") or self.rng.choice(sorted(self.vms))

    def f_kill(self):
        vm = self.pick_vm()
        self.expect_restart[vm] += 1
        self.kills[vm] += 1
        self.ssh(vm, "systemctl kill -s KILL kilotun", check=True)
        t = time.time()
        self.log("fault", kind="kill", vm=vm)
        self.wait_active(vm, 60)
        return t, "kill"

    def f_reboot(self):
        vm = self.pick_vm()
        self.scan(vm, "before reboot")
        self.reboots[vm] += 1
        self.ssh(vm, "systemctl reboot", timeout=10)
        self.log("fault", kind="reboot", vm=vm)
        self.hold(10)
        self.wait_ssh(vm, 600)
        self.ssh(vm, "systemctl is-system-running --wait", timeout=300)
        return self.wait_active(vm, 120), "reboot"

    def f_reload(self):
        vm = self.pick_vm()
        before = (self.ping_ok, self.ping_all)
        self.ssh(vm, "systemctl reload kilotun", check=True)
        self.log("fault", kind="reload", vm=vm)
        # The same config again: the tunnel should carry on through it.
        self.hold(30)
        ok, n = self.ping_ok - before[0], self.ping_all - before[1]
        self.log("reload_pings", ok=ok, of=n)
        return time.time(), "reload"

    def f_clock(self):
        vm = self.pick_vm()
        offset = self.rng.choice([-1, 1]) * self.rng.randint(600, 7200)
        self.ssh(vm, f"date -s @$(( $(date +%s) + {offset} ))", check=True)
        self.log("fault", kind="clock_step", vm=vm, offset_s=offset)
        t = time.time()
        self.wait_up(t, "clock_step")
        self.hold(self.rng.randint(60, 180))
        self.ssh(vm, f"date -s @{int(time.time())}", check=True)
        self.log("fault", kind="clock_restore", vm=vm)
        return time.time(), "clock_restore"

    def f_cut(self):
        seconds = self.rng.randint(240, 400)
        self.control(cut=True)
        self.log("fault", kind="cut", seconds=seconds)
        self.hold(seconds)
        self.control()
        return time.time(), "cut"

    def f_impair(self):
        c = {"loss": self.rng.choice([0.005, 0.01, 0.03, 0.1]), "burst": self.rng.choice([0, 0.2, 0.5]),
             "delay_ms": self.rng.randint(1, 120), "jitter_ms": self.rng.randint(0, 30),
             "reorder": self.rng.choice([0, 0.01, 0.1, 0.25]),
             "duplicate": self.rng.choice([0, 0.01, 0.05])}
        seconds = self.rng.randint(180, 420)
        self.control(**c)
        self.log("fault", kind="impair", seconds=seconds)
        before = (self.ping_ok, self.ping_all)
        self.hold(seconds)
        self.control()
        ok, n = self.ping_ok - before[0], self.ping_all - before[1]
        self.log("impair_pings", ok=ok, of=n)
        return time.time(), "impair"

    def f_mtu(self):
        seconds = self.rng.randint(180, 300)
        for vm in self.vms:
            self.ssh(vm, "ip link set link0 mtu 1280", check=True)
        self.control(mtu=1280)
        self.log("fault", kind="mtu1280", seconds=seconds)
        # A smaller path MTU must not stop the tunnel: it has to be up while it lasts.
        self.wait_up(time.time(), "mtu1280")
        self.hold(seconds)
        for vm in self.vms:
            self.ssh(vm, "ip link set link0 mtu 1500", check=True)
        self.control()
        return time.time(), "mtu_restore"

    def f_memory(self):
        vm = self.pick_vm()
        seconds = self.rng.randint(120, 240)
        hog = ("import time; n=int(open('/proc/meminfo').read().split('MemAvailable:')[1].split()[0])"
               "*1024*85//100; b=bytearray(n); [b.__setitem__(i,1) for i in range(0,n,4096)];"
               f" time.sleep({seconds})")
        self.ssh(vm, f"systemd-run --unit kt-hog --collect python3 -c \"{hog}\"", check=True)
        self.log("fault", kind="memory", vm=vm, seconds=seconds)
        self.hold(seconds + 10)
        self.ssh(vm, "systemctl stop kt-hog 2>/dev/null; true")
        return time.time(), "memory"

    def f_recovery_blocked(self):
        initiator = next(v for v, c in self.vms.items() if c["role"] == "initiator")
        self.control(drop_udp_ports=[self.cfg["recovery_port"]])
        self.expect_restart[initiator] += 1
        self.kills[initiator] += 1
        self.ssh(initiator, "systemctl kill -s KILL kilotun", check=True)
        self.log("fault", kind="recovery_blocked", vm=initiator)
        # A restarted initiator can only come back over recovery: it must stay dark, and say
        # why, while the port is blocked.
        end, told = time.time() + 90, False
        while time.time() < end:
            self.tick()
            s = self.last.get(initiator)
            if s and s.get("health"):
                if not s["health"]["dark"]:
                    raise Failed(f"{initiator}: not dark with recovery blocked: {s}")
                told = told or s["health"]["recovery"] is not None
        if not told:
            raise Failed(f"{initiator}: health never said recovery is failing")
        self.control()
        return time.time(), "recovery_blocked"

    FAULTS = ["f_kill", "f_reboot", "f_reload", "f_clock", "f_cut", "f_impair", "f_mtu",
              "f_memory", "f_recovery_blocked"]

    # --- the run --------------------------------------------------------------------------

    def settle(self):
        """Both ends up, agreeing, with the tunnel carrying pings."""
        self.wait_up(time.time(), "start", record=False)
        end = time.time() + 60
        while time.time() < end:
            self.tick()
            a, b = (self.last.get(vm) for vm in self.vms)
            if (a and b and a.get("health") and b.get("health") and not a["health"]["dark"]
                    and a["health"]["epoch_id"] == b["health"]["epoch_id"]):
                return
        raise Failed(f"the ends don't agree on an epoch: {json.dumps(self.last)}")

    def self_test(self):
        """Proves the PSK check catches a PSK kilotun didn't install: set one by hand, again
        and again, until the check fails the run."""
        self.settle()
        vm = sorted(self.vms)[0]
        start = time.time()
        try:
            while time.time() - start < 120:
                self.ssh(vm, "kt-probe inject-psk", check=True)
                self.tick()
        except Failed as e:
            self.log("self_test_caught", after_s=round(time.time() - start, 1), reason=str(e))
            return True
        self.log("self_test_missed")
        return False

    def run(self):
        start = time.time()
        deadline = start + self.cfg["duration_s"]
        self.control()
        self.settle()
        self.log("settled", seconds=round(time.time() - start, 1))
        while time.time() < deadline:
            cycle = list(self.cfg.get("faults") or self.FAULTS)
            self.rng.shuffle(cycle)
            for name in cycle:
                if time.time() >= deadline:
                    break
                since, label = getattr(self, name)()
                took = self.wait_up(since, label)
                self.faults.append({"fault": label, "recovered_s": took})
                self.hold(self.rng.randint(60, 180))
                self.settle()
        self.finish(start)

    def finish(self, start):
        self.scan_all("end")
        ends = {}
        for vm in self.vms:
            raw = self.ssh(vm, "kt-probe crashes", timeout=120)
            ends[vm] = json.loads(raw) if raw else None
            e = ends[vm]
            if e is None:
                raise Failed(f"{vm}: the crash scan didn't run")
            if e["panics"] or e["other_ends"] or e["killed_9"] != self.kills[vm]:
                raise Failed(f"{vm}: the daemon ended in ways the schedule doesn't explain: {e}, "
                             f"{self.kills[vm]} kills injected")
        trend = trends(os.path.join(self.run_dir, "samples.jsonl"))
        for vm, t in trend.items():
            if t["rss_kib_per_h"] is not None and t["rss_kib_per_h"] > 1024:
                raise Failed(f"{vm}: resident memory grows {t['rss_kib_per_h']:.0f} KiB an hour")
            if t["fds_per_h"] is not None and t["fds_per_h"] > 1:
                raise Failed(f"{vm}: open descriptors grow {t['fds_per_h']:.2f} an hour")
        summary = summarize(self, start, ends, trend)
        with open(os.path.join(self.run_dir, "summary.json"), "w") as f:
            json.dump(summary, f, indent=1)
        print_summary(summary)


def trends(path):
    """Per VM, the growth of RSS and descriptors an hour: one slope fitted across every process
    lifetime of at least ten minutes, each with its own intercept, from one sample a minute
    after its first two minutes."""
    per = {}
    with open(path) as f:
        for line in f:
            s = json.loads(line)
            if s.get("down") or not s.get("pid") or "rss_kb" not in s:
                continue
            seg = per.setdefault(s["vm"], {}).setdefault((s["boot"], s["pid"]), [])
            if not seg or s["t"] - seg[-1]["t"] >= 60:
                seg.append(s)
    out = {}
    for vm, segs in per.items():
        res = {}
        for field in ("rss_kb", "fds"):
            sxy = sxx = 0.0
            used = 0
            for pts in segs.values():
                pts = [p for p in pts if p["t"] - pts[0]["t"] >= 120 and field in p]
                if len(pts) < 2 or pts[-1]["t"] - pts[0]["t"] < 600:
                    continue
                used += 1
                mt = sum(p["t"] for p in pts) / len(pts)
                my = sum(p[field] for p in pts) / len(pts)
                sxy += sum((p["t"] - mt) * (p[field] - my) for p in pts)
                sxx += sum((p["t"] - mt) ** 2 for p in pts)
            slope = sxy / sxx * 3600 if sxx else None
            res["rss_kib_per_h" if field == "rss_kb" else "fds_per_h"] = slope
            res["lifetimes"] = used
        last = max((p for pts in segs.values() for p in pts), key=lambda p: p["t"])
        res["rss_kib_last"], res["fds_last"] = last.get("rss_kb"), last.get("fds")
        out[vm] = res
    return out


def summarize(soak, start, ends, trend):
    by = {}
    for r in soak.recoveries:
        by.setdefault(r["fault"], []).append(r["s"])
    epochs = {}
    with open(os.path.join(soak.run_dir, "samples.jsonl")) as f:
        prev = {}
        for line in f:
            s = json.loads(line)
            h = s.get("health")
            if not h or h.get("epoch") is None:
                continue
            key = (s["vm"], s["boot"], s["pid"])
            if key in prev and h["epoch"] > prev[key]:
                epochs[s["vm"]] = epochs.get(s["vm"], 0) + h["epoch"] - prev[key]
            prev[key] = h["epoch"]
    return {
        "hours": round((time.time() - start) / 3600, 2),
        "seed": soak.cfg["seed"],
        "faults": len(soak.faults),
        "fault_kinds": sorted({f["fault"] for f in soak.faults}),
        "recovery_s": {k: {"n": len(v), "max": max(v), "median": sorted(v)[len(v) // 2]}
                       for k, v in sorted(by.items())},
        "bound_s": soak.cfg["bound_s"],
        "epochs": epochs,
        "pings": {"ok": soak.ping_ok, "of": soak.ping_all},
        "kills": soak.kills, "reboots": soak.reboots,
        "daemon_ends": ends,
        "secret_scans": len(soak.scans),
        "trend": trend,
    }


def print_summary(s):
    print(f"\nsoak passed: {s['hours']} h, seed {s['seed']}, {s['faults']} faults")
    for k, v in s["recovery_s"].items():
        print(f"  {k}: {v['n']}x, back in median {v['median']} s, max {v['max']} s "
              f"(bound {s['bound_s']} s)")
    print(f"  epochs: {s['epochs']}; pings answered: {s['pings']['ok']} of {s['pings']['of']}")
    print(f"  kills {s['kills']}, reboots {s['reboots']}, secret scans {s['secret_scans']}, no hits")
    for vm, t in s["trend"].items():
        print(f"  {vm}: RSS {t['rss_kib_last']} KiB, {t['fds_last']} fds; growth an hour: "
              f"RSS {fmt(t['rss_kib_per_h'])} KiB, fds {fmt(t['fds_per_h'])} "
              f"(over {t['lifetimes']} lifetimes)")


def fmt(x):
    return "n/a" if x is None else f"{x:.2f}"


def main():
    with open(sys.argv[1]) as f:
        cfg = json.load(f)
    soak = Soak(cfg)
    try:
        if cfg.get("self_test"):
            sys.exit(0 if soak.self_test() else 1)
        soak.run()
    except Failed as e:
        soak.log("FAIL", reason=str(e))
        print(f"\nsoak FAILED: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
