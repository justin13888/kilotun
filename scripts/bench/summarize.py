#!/usr/bin/env python3
"""Summarize a dataplane.sh results.csv and apply the README's decision rule.

    summarize.py RESULTS_CSV [--baseline IMPL]

Per implementation and direction it prints the median throughput with its interquartile range,
the median retransmits, host CPU seconds per gigabit, the total UDP receive-buffer drops and the
median bytes per skb on the veth pair, as a Markdown table. Then the rule: the baseline (the kernel by default) wins a direction only if its
first quartile beats the third quartile of the best other implementation, that is, its median is
higher beyond the runs' spread.
"""

import csv
import statistics
import sys
from collections import defaultdict


def quartiles(xs):
    xs = sorted(xs)
    if len(xs) < 2:
        return xs[0], xs[0], xs[0]
    q1, q2, q3 = statistics.quantiles(xs, n=4, method="inclusive")
    return q1, q2, q3


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    path = args[0]
    baseline = args[args.index("--baseline") + 1] if "--baseline" in args else "kernel"

    rows = defaultdict(list)
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            rows[(r["impl"], r["direction"])].append(r)

    print("| Implementation | Direction | Runs | Gbit/s median (IQR) | Retransmits median "
          "| CPU s per Gbit | Receive-buffer drops | Bytes per skb |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- |")
    stats = {}
    for (impl, d), rs in sorted(rows.items()):
        g = [float(r["gbps"]) for r in rs]
        q1, q2, q3 = quartiles(g)
        stats[(impl, d)] = (q1, q2, q3)
        cpu = statistics.median(float(r["cpu_busy_s"]) / (float(r["gbps"]) or 1) for r in rs)
        retx = statistics.median(int(r["retransmits"]) for r in rs)
        drops = sum(int(r["udp_rcvbuf_errors"]) for r in rs)
        skb = statistics.median(int(r["bytes_per_skb"]) for r in rs) if "bytes_per_skb" in rs[0] else "n/a"
        print(f"| {impl} | {d} | {len(rs)} | {q2:.2f} ({q1:.2f} to {q3:.2f}) | {retx:.0f} "
              f"| {cpu:.2f} | {drops} | {skb} |")

    print()
    for d in sorted({d for _, d in stats}):
        others = [(s[1], i) for (i, dd), s in stats.items() if dd == d and i != baseline]
        if (baseline, d) not in stats or not others:
            continue
        _, best = max(others)
        b, o = stats[(baseline, d)], stats[(best, d)]
        if b[0] > o[2]:
            verdict = f"{baseline} wins"
        elif o[0] > b[2]:
            verdict = f"{best} wins"
        else:
            verdict = "within the spread"
        print(f"- {d}: {baseline} {b[1]:.2f} against the best other, {best} {o[1]:.2f}: {verdict}")


if __name__ == "__main__":
    main()
