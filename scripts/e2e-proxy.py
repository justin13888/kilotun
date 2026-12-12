"""A hostile recovery path for scripts/e2e.sh: relays UDP between one client and the
responder's recovery port, and for every datagram also replays, reorders, truncates and rewrites.

Usage: python3 -I e2e-proxy.py LISTEN_PORT TARGET_HOST TARGET_PORT
Stops when stdin closes. Prints the count of altered datagrams sent on exit.
"""

import random
import select
import socket
import sys

listen_port, host, port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
front.bind(("127.0.0.1", listen_port))
back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
back.connect((host, port))
client = None
seen = []  # every datagram so far, both ways, for replays
held = []  # (socket, destination, bytes) held back one round, for reordering
altered = 0


def send(sock, to, data):
    if to is None:
        sock.send(data)
    else:
        sock.sendto(data, to)


def hostile(sock, to, data):
    global altered
    flipped = bytearray(data)
    flipped[random.randrange(len(data))] ^= 1 << random.randrange(8)
    copies = [
        data[: random.randrange(len(data))],  # truncated
        bytes(flipped),  # one bit flipped
        data[:8] + bytes(random.randrange(256) for _ in data[8:]),  # body rewritten
    ]
    if seen:
        copies.append(random.choice(seen))  # replayed
    for c in copies:
        send(sock, to, c)
        altered += 1
    seen.append(data)
    # Reorder: a datagram is held back until the next one is sent, half the time.
    if random.random() < 0.5:
        held.append((sock, to, data))
    else:
        send(sock, to, data)
        while held:
            send(*held.pop())


while True:
    ready, _, _ = select.select([front, back, sys.stdin], [], [], 0.5)
    if sys.stdin in ready and not sys.stdin.read(1):
        break
    if front in ready:
        data, client = front.recvfrom(4096)
        hostile(back, None, data)
    if back in ready and client is not None:
        data = back.recv(4096)
        hostile(front, client, data)
    if not ready:
        while held:
            send(*held.pop())
print(altered)
