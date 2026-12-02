AMAGI
=====

*ama-gi* is the oldest known written word for "freedom" (Sumerian, c. 2300 BC).

AMAGI is a peer-to-peer electronic cash system with **zero-fee transactions**, a **fixed supply**
and a **fair launch**: no premine, no founders' allocation, no ICO. Every coin that will ever exist
is created by mining, starting from the genesis block.

| | |
|---|---|
| Genesis | 1 December 2026, 22:00:00 UTC |
| Block time | 30 seconds |
| Block reward | 4 AMG, halving every 4,207,680 blocks (about 4 years) |
| Maximum supply | 33,661,435.4950784 AMG (limit of the reward series: 33,661,440) |
| Proof of work | SHA-256d, merged mining (AuxPoW, chain ID 333) |
| Difficulty | ASERT, 1 hour half-life, anchored at genesis |
| Fees | none required: free transactions carry a small anti-spam proof |
| Addresses | `amg1...` (native), `A...` (legacy) |
| Ports | 33333 (P2P), 33332 (RPC) |

Zero fees, without spam
-----------------------

A transaction may pay no fee at all. Instead, its txid must carry a small memory-hard proof of
work: Argon2id(txid, 4 MiB) with at least 6 leading zero bits. It takes 64 attempts on average:
about 0.1 s on a desktop CPU (measured: ~2 ms per attempt), longer on slow phones; flooding the network with millions of transactions becomes expensive.
This rule is enforced by consensus.

* Free transactions: at most 4,000 per block.
* Paid transactions (at least 1 satoshi per byte) form a priority lane, limited to 30% of the block,
  so free transactions always have room.
* Miners are paid by the block reward.

See [doc/free-transactions.md](doc/free-transactions.md). With the wallet, a free payment is one command:

```
amagi-cli sendfree '{"amg1q...": 0.5}'
```

Install (Linux, or Windows with WSL)
------------------------------------

```
sudo apt-get install -y build-essential cmake pkg-config python3 libboost-dev libevent-dev libsqlite3-dev
cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_GUI=OFF -DENABLE_IPC=OFF -DWITH_ZMQ=OFF -DBUILD_BITCOIN_BIN=OFF
cmake --build build -j"$(nproc)"
sudo install -m 0755 build/bin/amagid build/bin/amagi-cli /usr/local/bin/
```

On Windows, first open PowerShell as administrator and run `wsl --install`, then run the commands
above inside Ubuntu.

Run a node and mine
-------------------

```
amagid -daemon
amagi-cli createwallet main
amagi-cli getnewaddress
amagi-cli generatetoaddress 1 <your amg1 address> 100000000
```

There are no DNS seeds yet. New nodes connect to the launch node (77.216.157.87:33333) automatically after
one minute; you can also add peers with `-addnode=<ip>:33333`
(or `addnode=<ip>:33333` in `~/.amagi/amagi.conf`). Mined coins can be spent after 100 confirmations.

Pools and merged-mining setups can use `getblocktemplate`, or `createauxblock` / `submitauxblock`.

Data directory: `~/.amagi`. Configuration file: `~/.amagi/amagi.conf`.

Security
--------

AMAGI is new software. It has been tested extensively, but it has not had an external audit.
Do not store value you cannot afford to lose. Report vulnerabilities privately through the
repository's security advisories, not in public issues.

License
-------

AMAGI is released under the MIT license, see [COPYING](COPYING). It is derived from open-source
cryptocurrency software released under the same license; the original copyright notices are kept,
as the license requires.
