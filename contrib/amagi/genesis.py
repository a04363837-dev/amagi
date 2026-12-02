#!/usr/bin/env python3
"""AMAGI launch tool: builds the genesis blocks for a launch time and prints the exact lines for
src/kernel/chainparams.cpp (CreateAmagiGenesisBlock, CMainParams, CRegTestParams).

ASERT is anchored at the genesis timestamp: from that second on, the chain counts as behind schedule if no blocks are
mined, and whoever mines first can catch up the missed blocks at the easiest difficulty (one day late = 2880 blocks).
So pick a launch time a few minutes in the future, build/release with it, and start mining at that time.

  genesis.py --selfcheck                      reproduce Bitcoin's regtest genesis and the current AMAGI genesis
  genesis.py --time 2026-12-01T12:00:00Z      genesis for that launch time (also accepts a unix time, or "now")
  genesis.py --time now --message "..."       custom coinbase message (<= 90 bytes recommended)
  genesis.py --time now --pubkey 02ab...      custom genesis output key (the genesis coinbase is unspendable anyway)
"""
import argparse, datetime, hashlib, struct, sys, time

COIN = 100_000_000
REWARD = 4 * COIN
MAIN_BITS = 0x1e0fffff      # = powLimit 00000fff...ff in compact form (asserted below)
REGTEST_BITS = 0x207fffff
REGTEST_TIME = 1795910400
MAIN_POW_LIMIT = int("00000fff" + "f" * 56, 16)
DEFAULT_MESSAGE = "AMAGI 01/Dec/2026 ama-gi: the oldest word for freedom. Zero fees, fixed supply."
DEFAULT_PUBKEY = ("0417351a7d589776b31c49deb252a00594308b61cd23c72b3da3477bb01647f49ce268611833159332f8b01fcedf13374d"
                  "fa150731e90e2937bd787dec0efcd620")

# Key of Bitcoin's genesis output, used only by the self-check that reproduces Bitcoin's regtest genesis.
SATOSHI_PUBKEY = ("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec1"
                  "12de5c384df7ba0b8d578a4c702b6bf11d5f")

def dsha(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def push(b):
    n = len(b)
    if n < 0x4c: return bytes([n]) + b
    if n <= 0xff: return b"\x4c" + bytes([n]) + b
    return b"\x4d" + struct.pack("<H", n) + b
def varint(n): return bytes([n]) if n < 0xfd else b"\xfd" + struct.pack("<H", n)
def set_compact(bits):
    size, word = bits >> 24, bits & 0x007fffff
    return word >> (8 * (3 - size)) if size <= 3 else word << (8 * (size - 3))
def get_compact(n):
    size = (n.bit_length() + 7) // 8
    comp = n << (8 * (3 - size)) if size <= 3 else n >> (8 * (size - 3))
    if comp & 0x00800000: comp >>= 8; size += 1
    return comp | (size << 24)

def merkle_root(msg, pubkey, reward):
    # Same coinbase as CreateGenesisBlock(): scriptSig = 486604799 (0x1d00ffff) << CScriptNum(4) << message
    ss = push(bytes.fromhex("ffff001d")) + push(b"\x04") + push(msg.encode())
    spk = push(bytes.fromhex(pubkey)) + b"\xac"
    tx = (struct.pack("<i", 1) + b"\x01" + b"\x00" * 32 + b"\xff\xff\xff\xff" + varint(len(ss)) + ss + b"\xff\xff\xff\xff"
          + b"\x01" + struct.pack("<q", reward) + varint(len(spk)) + spk + struct.pack("<I", 0))
    return dsha(tx)

def genesis(msg, t, bits, reward=REWARD, pubkey=DEFAULT_PUBKEY, version=1, nonce=0, find=True):
    merkle = merkle_root(msg, pubkey, reward)
    target = set_compact(bits)
    prefix = struct.pack("<i", version) + b"\x00" * 32 + merkle + struct.pack("<II", t, bits)
    while nonce <= 0xffffffff:
        h = dsha(prefix + struct.pack("<I", nonce))[::-1]
        if not find or int.from_bytes(h, "big") <= target:
            return nonce, h.hex(), merkle[::-1].hex()
        nonce += 1
    raise SystemExit("no nonce found: change the message or the time by one second")

def parse_time(s):
    if s == "now": return int(time.time()) + 600
    if s.isdigit(): return int(s)
    return int(datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())

def selfcheck():
    ok = genesis("The Times 03/Jan/2009 Chancellor on brink of second bailout for banks", 1296688602, REGTEST_BITS,
                 50 * COIN, pubkey=SATOSHI_PUBKEY, nonce=2, find=False)[1] == "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    ok &= genesis(DEFAULT_MESSAGE, 1796162400, MAIN_BITS, nonce=705158, find=False)[1] == \
        "00000ab3ace2a2b379037ec5ec2e8be50e0684eb07e9a9c68fa1eafa66ac8a5a"
    ok &= get_compact(MAIN_POW_LIMIT) == MAIN_BITS
    print("self-check:", "OK" if ok else "FAILED"); return ok

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--time", help="launch time: unix seconds, ISO 8601 (UTC), or 'now' (= now + 10 minutes)")
    ap.add_argument("--message", default=DEFAULT_MESSAGE)
    ap.add_argument("--pubkey", default=DEFAULT_PUBKEY, help="hex public key of the genesis output")
    ap.add_argument("--selfcheck", action="store_true")
    a = ap.parse_args()
    if not selfcheck(): sys.exit(1)
    if a.selfcheck: return
    if not a.time: ap.error("--time is required")
    t = parse_time(a.time)
    if len(a.message.encode()) > 90: print("warning: message longer than 90 bytes", file=sys.stderr)
    if '"' in a.message or "\\" in a.message: ap.error("message must not contain quotes or backslashes")
    when = datetime.datetime.fromtimestamp(t, datetime.timezone.utc)
    print(f"launch time {t} = {when:%Y-%m-%d %H:%M:%S} UTC; mining main genesis (~1M hashes)...", file=sys.stderr)
    mn, mh, mr = genesis(a.message, t, MAIN_BITS, pubkey=a.pubkey)
    rt = REGTEST_TIME  # regtest keeps a fixed time in the past, so tests can mine before the launch
    rn, rh, rr = genesis(a.message, rt, REGTEST_BITS, pubkey=a.pubkey)
    assert mr == rr
    print("// CreateAmagiGenesisBlock():")
    print(f'    const char* pszTimestamp = "{a.message}";')
    print(f'    const CScript genesisOutputScript = CScript() << "{a.pubkey}"_hex << OP_CHECKSIG;')
    print("// CMainParams:")
    print(f"        genesis = CreateAmagiGenesisBlock({t}, {mn}, 0x{MAIN_BITS:08x}, 1, 4 * COIN);")
    print(f'        assert(consensus.hashGenesisBlock == uint256{{"{mh}"}});')
    print(f'        assert(genesis.hashMerkleRoot == uint256{{"{mr}"}});')
    print(f"            .nTime    = {t},   // chainTxData")
    print("// CRegTestParams:")
    print(f"        genesis = CreateAmagiGenesisBlock({rt}, {rn}, 0x{REGTEST_BITS:08x}, 1, 4 * COIN);")
    print(f'        assert(consensus.hashGenesisBlock == uint256{{"{rh}"}});')
    print(f'        assert(genesis.hashMerkleRoot == uint256{{"{rr}"}});')
    print(f"// Start the first miner at {when:%Y-%m-%d %H:%M:%S} UTC (not later: every missed 30 s is a block that the"
          " first miner can take at the easiest difficulty). Keep at least one miner running at all times.")

if __name__ == "__main__":
    main()
