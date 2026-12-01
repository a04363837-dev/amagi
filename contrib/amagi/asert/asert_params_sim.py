#!/usr/bin/env python3
"""AMAGI: simulations of anchored ASERT with 30 s blocks, used to choose the half-life (HL), and to check the stall
rescue rule (a block stamped more than G seconds after the newest of the previous 11 timestamps uses powLimit).

Difficulty is relative to the starting difficulty and computed with the same formula as CalculateASERT (floating point
here: it only matters for the dynamics, the exact integer code is checked separately against the official vectors).
The target of a block is fixed by its parent, so waiting does not make the current block easier.
Honest miners stamp max(MTP+1, now). FTL = MAX_FUTURE_BLOCK_TIME. Usage: asert_params_sim.py [quick]
"""
import math, random, sys
SP = 30
POW_LIMIT_LOG2 = -6        # powLimit difficulty relative to the hashrate that stays (one CPU, ~3 MH/s, vs 2^20 hashes per 30 s)
QUICK = len(sys.argv) > 1

class Chain:
    def __init__(self, hl, ftl=7200, rescue=None, log2d0=0.0, seed=1):
        self.hl, self.ftl, self.rescue, self.rng = hl, ftl, rescue, random.Random(seed)
        self.ts = [0]; self.h = 0; self.now = 0.0; self.log2d0 = log2d0; self.rescued = 0
    def log2diff(self):
        # anchored ASERT: target = T0 * 2^((t_prev - (t_gen - SP) - SP*(h_prev+1)) / HL), capped at powLimit
        e = (self.ts[-1] + SP - SP * (self.h + 1)) / self.hl
        return max(self.log2d0 - e, POW_LIMIT_LOG2)
    def mtp(self):
        w = sorted(self.ts[-11:]); return w[len(w) // 2]
    def step(self, hashrate, stamp=None, cheat_rescue=False):
        """Mine one block; stamp(now, mtp, prev) -> timestamp (None: honest). Returns the solve time."""
        start = self.now
        dt = self.rng.expovariate(1.0) * SP * 2.0 ** min(self.log2diff(), 900) / hashrate
        when = start + dt; rescued = False
        if self.rescue is not None:
            # earliest real time at which a block may be stamped > max(last 11) + G and still be <= now + FTL
            r_ts = max(self.ts[-11:]) + self.rescue + 1
            if cheat_rescue: r_real = max(start, r_ts - self.ftl)       # attacker stamps as far ahead as allowed
            else: r_real = max(start, r_ts)                              # honest: stamped with the real time
            if r_real < when:
                when = r_real + self.rng.expovariate(1.0) * SP * 2.0 ** POW_LIMIT_LOG2 / hashrate; rescued = True
        self.now = when
        if rescued:
            t = max(r_ts, int(self.now))
        else:
            honest = max(self.mtp() + 1, int(self.now))
            t = honest if stamp is None else stamp(self.now, self.mtp(), self.ts[-1])
            t = max(self.mtp() + 1, min(t, int(self.now) + self.ftl))
            if self.rescue is not None and t > max(self.ts[-11:]) + self.rescue:
                rescued = True   # a forward stamp that happens to qualify would have to carry powLimit bits
        self.rescued += rescued
        self.ts.append(t); self.h += 1
        return self.now - start
    def ahead_blocks(self):
        return self.h - self.now / SP

def honest_noise(hl, n, rescue=None):
    c = Chain(hl, rescue=rescue, seed=7); sts = []; ld = []
    for _ in range(n):
        sts.append(c.step(1.0)); ld.append(c.log2diff() * math.log(2))
    m = sum(ld) / n; sd = math.sqrt(sum((x - m) ** 2 for x in ld) / n)
    hours = {}; t = 0.0
    for s in sts:
        t += s; hours[int(t // 3600)] = hours.get(int(t // 3600), 0) + 1
    hv = list(hours.values())[1:-1]; hm = sum(hv) / len(hv)
    hsd = math.sqrt(sum((x - hm) ** 2 for x in hv) / len(hv))
    return sum(sts) / n, sd * 100, max(sts) / 60, hsd / 120 * 100, c.rescued

def step_change(hl, factor, horizon_h):
    """Hashrate jumps from 1 to `factor` (chain in equilibrium). Returns (blocks above(+)/below(-) schedule at the end,
    hours until the difficulty first gets within 10% of the new equilibrium, longest single block in minutes)."""
    c = Chain(hl, seed=11); hit = None; longest = 0.0; goal = math.log2(factor)
    while c.now < horizon_h * 3600:
        longest = max(longest, c.step(factor))
        if hit is None and abs(c.log2diff() - goal) < math.log2(1.1): hit = c.now / 3600
    return c.ahead_blocks(), hit, longest / 60

def launch(hl, cpu_log2, late_s):
    """Launch: the first miner has 2^cpu_log2 x the powLimit hashrate and starts late_s seconds after the genesis
    timestamp. Returns (blocks above schedule after 2 days, hours until difficulty within 10% of equilibrium)."""
    c = Chain(hl, log2d0=0.0, seed=13); c.now = float(late_s)
    hit = None; goal = cpu_log2 + POW_LIMIT_LOG2 * 0   # difficulty in powLimit units: equilibrium = 2^cpu_log2
    while c.now < late_s + 2 * 86400:
        c.step(2.0 ** cpu_log2)
        if hit is None and abs(c.log2diff() - cpu_log2) < math.log2(1.1): hit = (c.now - late_s) / 3600
    return c.ahead_blocks() + late_s / SP, c.ahead_blocks(), hit

def cliff(hl, log2_ratio, rescue):
    """A merged miner 2^k times larger than everyone else leaves. Returns (hours to the next block, hours until the
    chain again makes >= 60 blocks per hour, blocks mined in that interval). Gives up after 1 year."""
    c = Chain(hl, rescue=rescue, log2d0=log2_ratio, seed=5); first = None; window = []
    while c.now < 3600 * 24 * 365:
        c.step(1.0); window.append(c.now)
        if first is None: first = c.now / 3600
        while window and window[0] < c.now - 3600: window.pop(0)
        if len(window) >= 60: return first, c.now / 3600, c.h
    return (first if first is not None else float("inf")), float("inf"), c.h

def forward_stamp(hl, ftl, p, n, rescue):
    """A miner with hashrate share p stamps every block at now+FTL. Returns (mean solve time, extra blocks, rescues)."""
    c = Chain(hl, ftl, rescue, seed=3); tot = 0.0
    for _ in range(n):
        mine = c.rng.random() < p
        tot += c.step(1.0, stamp=(lambda now, m, prev: int(now) + ftl) if mine else None, cheat_rescue=mine)
    return tot / n, c.ahead_blocks(), c.rescued

def backdating_majority(hl, ftl, p, n, rescue):
    """A miner with share p stamps its blocks as LOW as allowed (MTP+1), hoping to age the window enough to mint
    rescue (powLimit) blocks; it also stamps those as far ahead as allowed. Returns (rescue blocks, mean solve time)."""
    c = Chain(hl, ftl, rescue, seed=9); tot = 0.0
    for _ in range(n):
        mine = c.rng.random() < p
        tot += c.step(1.0, stamp=(lambda now, m, prev: m + 1) if mine else None, cheat_rescue=mine)
    return c.rescued, tot / n

def majority_pattern(hl, ftl, n, rescue):
    """Earlier reviewer's majority pattern (all hashrate): two blocks at prev+600, one back at MTP+1, then fillers."""
    c = Chain(hl, ftl, rescue, seed=4); phase = [0]
    def stamp(now, m, prev):
        if phase[0] in (1, 2) or (phase[0] == 0 and prev + 1200 <= now + ftl - 200):
            if phase[0] < 2: phase[0] += 1; return prev + 600
            phase[0] = 0; return m + 1
        return max(m + 1, prev + 1)
    for _ in range(n): c.step(1.0, stamp)
    return c.h * SP / c.now, c.rescued

if __name__ == "__main__":
    N = 60_000 if QUICK else 400_000
    HLS = [1800, 3600, 7200, 14400]
    G = 3 * 3600          # rescue delay used by AMAGI: FTL (2 h) + 1 h margin
    print(f"1) Honest miners, constant hashrate ({N} blocks; rescue G={G}s enabled)")
    print("   HL      mean solve  difficulty sd  longest gap  blocks/hour sd  rescue blocks")
    for hl in HLS:
        m, sd, mx, hsd, r = honest_noise(hl, N, G)
        print(f"   {hl:6d}  {m:8.2f} s  {sd:9.2f} %  {mx:8.1f} min  {hsd:9.1f} %  {r:8d}")
    print("2) Hashrate steps: blocks above(+)/below(-) schedule afterwards; hours to reach within 10% of the new difficulty; longest block")
    for hl in HLS:
        up = step_change(hl, 10.0, 100); dn = step_change(hl, 0.1, 200); up1k = step_change(hl, 1000.0, 100)
        print(f"   HL {hl:6d}: x10 arrives {up[0]:+6.0f} blocks {up[1]:5.1f} h | x1000 arrives {up1k[0]:+6.0f} blocks {up1k[1]:5.1f} h"
              f" | x10 leaves {dn[0]:+6.0f} blocks {dn[1]:5.1f} h, longest block {dn[2]:5.1f} min")
    print("2b) Launch: one CPU (2^6 x powLimit hashrate) starts mining on time / 1 day / 7 days after the genesis timestamp")
    for hl in (3600, 7200):
        r = [launch(hl, 6, late) for late in (0, 86400, 7 * 86400)]
        print(f"   HL {hl:5d}: " + " | ".join(f"late {late//86400:d} d: {tot:6.0f} blocks above schedule in 2 days, equilibrium after {hit:5.1f} h"
                                       for late, (tot, _, hit) in zip((0, 86400, 7 * 86400), r)))
    print("3) Cliff: a miner 2^k x everyone else leaves (first block h / back to >=60 blocks per hour h / blocks meanwhile)")
    for hl in (3600, 7200):
        for rescue in (None, G):
            res = [cliff(hl, k, rescue) for k in (6, 10, 18, 30)]
            print(f"   HL {hl:5d} {'rescue' if rescue else 'no rescue':9s}: " +
                  " | ".join(f"2^{k}: {a:8.1f}/{b:8.1f}/{n:3d}" for k, (a, b, n) in zip((6, 10, 18, 30), res)))
    print("4) Timestamp attacks, rescue enabled (target 30 s)")
    for hl in (3600, 7200):
        fs = [forward_stamp(hl, 7200, p, N // 4, G) for p in (0.01, 0.10, 0.30, 0.60)]
        print(f"   HL {hl}: forward-stamping (+2h) share 1/10/30/60%: " +
              "  ".join(f"{m:5.2f}s extra {e:+4.0f} rescues {r}" for m, e, r in fs))
        bd = [backdating_majority(hl, 7200, p, N // 4, G) for p in (0.30, 0.60, 0.90)]
        print(f"   HL {hl}: backdating miner (MTP+1) share 30/60/90%: rescue blocks obtained " +
              " / ".join(str(r) for r, _ in bd) + " (mean solve " + " / ".join(f"{m:.1f}s" for _, m in bd) + ")")
        mj = majority_pattern(hl, 7200, N // 4, G)
        print(f"   HL {hl}: majority timestamp pattern: chain speed {mj[0]:.3f}x, rescue blocks {mj[1]}")
    print("5) Same rescue with G below FTL (unsafe, for comparison): forward-stamping miner with 1% share, G=3600")
    for hl in (3600,):
        m, e, r = forward_stamp(hl, 7200, 0.01, N // 4, 3600)
        print(f"   HL {hl}: rescue blocks obtained by the 1% miner: {r} of {N//4} blocks")
