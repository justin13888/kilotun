"""The link between the two stress VMs (scripts/vm-stress.sh), as an unprivileged relay.

QEMU's `-netdev dgram` sends each Ethernet frame as one UDP datagram. Each VM sends to its own
port here, and the relay forwards to the other VM, impaired as the control file says: loss in
bursts, delay with jitter, reordering, duplication, a cut, an MTU, and dropped UDP ports. The
file is JSON, reread when it changes; a key left out means no impairment of that kind:

    {"cut": false, "loss": 0.02, "burst": 0.3, "delay_ms": 20, "jitter_ms": 5,
     "reorder": 0.05, "duplicate": 0.01, "mtu": 1280, "drop_udp_ports": [51822]}

`loss` is the chance a burst starts and `burst` the chance the next frame stays in it, as
netem's Gilbert model. Counters go to the stats file every few seconds.

    relay.py LISTEN_A PEER_A LISTEN_B PEER_B CONTROL STATS SEED
"""

import heapq
import json
import os
import random
import selectors
import socket
import struct
import sys
import time

HOST = "127.0.0.1"


def udp_dst_port(frame):
    """The UDP destination port of an IPv4 frame's first fragment, or None."""
    if len(frame) < 14 + 20 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    frag_offset = struct.unpack("!H", ip[6:8])[0] & 0x1FFF
    if ip[9] != 17 or frag_offset != 0 or len(ip) < ihl + 4:
        return None
    return struct.unpack("!H", ip[ihl + 2 : ihl + 4])[0]


class Relay:
    def __init__(self, listen_a, peer_a, listen_b, peer_b, control, stats, seed):
        self.rng = random.Random(seed)
        self.control_path, self.stats_path = control, stats
        self.control, self.control_mtime = {}, None
        self.socks = {}
        for side, listen, peer in (("a", listen_a, peer_a), ("b", listen_b, peer_b)):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((HOST, listen))
            s.setblocking(False)
            # This side's VM sends to `listen` and receives at `peer`; a frame from the other
            # side leaves through this socket to it.
            self.socks[side] = (s, peer)
        self.queue, self.seq = [], 0
        self.in_burst = {"a": False, "b": False}
        self.counts = {}

    def count(self, key):
        self.counts[key] = self.counts.get(key, 0) + 1

    def reload(self):
        try:
            mtime = os.stat(self.control_path).st_mtime_ns
        except FileNotFoundError:
            mtime = None
        if mtime == self.control_mtime:
            return
        self.control_mtime = mtime
        try:
            with open(self.control_path) as f:
                self.control = json.load(f) if mtime else {}
        except (OSError, ValueError):
            return  # half-written: the next look sees it whole
        self.count("control_reloads")

    def lost(self, side):
        c = self.control
        if c.get("cut"):
            self.count("drop_cut")
            return True
        loss = c.get("loss", 0.0)
        if self.in_burst[side]:
            self.in_burst[side] = self.rng.random() < c.get("burst", 0.0)
        else:
            self.in_burst[side] = self.rng.random() < loss
        if self.in_burst[side]:
            self.count("drop_loss")
            return True
        return False

    def forward(self, side, frame, now):
        self.count(f"in_{side}")
        c = self.control
        if self.lost(side):
            return
        if c.get("mtu") and len(frame) > c["mtu"] + 14:
            self.count("drop_mtu")
            return
        if udp_dst_port(frame) in c.get("drop_udp_ports", []):
            self.count("drop_port")
            return
        copies = 2 if self.rng.random() < c.get("duplicate", 0.0) else 1
        for _ in range(copies):
            delay = c.get("delay_ms", 0) + self.rng.uniform(-1, 1) * c.get("jitter_ms", 0)
            if self.rng.random() < c.get("reorder", 0.0):
                delay = 0  # as netem: a reordered frame skips the delay the others wait
            self.seq += 1
            heapq.heappush(self.queue, (now + max(delay, 0) / 1000, self.seq, side, frame))
        if copies == 2:
            self.count("duplicated")

    def flush(self, now):
        while self.queue and self.queue[0][0] <= now:
            _, _, side, frame = heapq.heappop(self.queue)
            other = "b" if side == "a" else "a"
            sock, peer = self.socks[other]
            try:
                sock.sendto(frame, (HOST, peer))
                self.count(f"out_{other}")
            except OSError:
                self.count("send_errors")

    def write_stats(self):
        tmp = self.stats_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"t": time.time(), "control": self.control, "counts": self.counts}, f)
        os.replace(tmp, self.stats_path)

    def run(self):
        sel = selectors.DefaultSelector()
        for side, (sock, _) in self.socks.items():
            sel.register(sock, selectors.EVENT_READ, side)
        next_look = 0.0
        while True:
            now = time.monotonic()
            if now >= next_look:
                self.reload()
                self.write_stats()
                next_look = now + 2
            timeout = 0.2
            if self.queue:
                timeout = min(timeout, max(self.queue[0][0] - now, 0))
            for key, _ in sel.select(timeout):
                while True:
                    try:
                        frame = key.fileobj.recv(65535)
                    except BlockingIOError:
                        break
                    self.forward(key.data, frame, time.monotonic())
            self.flush(time.monotonic())


def main():
    la, pa, lb, pb = (int(x) for x in sys.argv[1:5])
    Relay(la, pa, lb, pb, sys.argv[5], sys.argv[6], int(sys.argv[7])).run()


if __name__ == "__main__":
    main()
