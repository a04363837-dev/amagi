# AMAGI: Zero-Fee Peer-to-Peer Electronic Cash

*1 December 2026*

## Abstract

Proof-of-work currencies made it possible to send value without a trusted third party, but users
still pay a third party of a kind: the fee market. As blocks fill, small payments become
uneconomical, which shuts out the people who could benefit most from open money. AMAGI keeps the
model that works (proof of work, a fixed supply, a fair launch, a fully verifying network) and
removes the mandatory fee. Spam, which fees used to deter, is priced instead with a small
memory-hard proof of work attached to each free transaction and verified by every node. Miners are
paid by the block reward. Paid transactions remain possible in a bounded priority lane.

## 1. Fair launch

There is no premine, no founders' allocation and no sale. The genesis block was created at
1 December 2026, 22:00:00 UTC; its single output is unspendable. Every AMG in circulation is created
by mining, under the same rules for everyone.

## 2. Supply

Blocks target 30 seconds. Each block creates 4 AMG, and the reward halves every 4,207,680 blocks
(about four years). Rewards are rounded down to whole base units at each halving and the genesis output is
unspendable, so the maximum spendable supply is 33,661,435.4950784 AMG (the series without rounding tends to
33,661,440). One AMG is divisible into
100,000,000 base units.

## 3. Transactions without fees

A transaction is **free** if it pays less than one base unit per byte of its non-witness size.
A free transaction is valid only if

    Argon2id(txid, salt = "AMAGI-antispam-v1", memory = 4 MiB, passes = 1)

has at least 6 leading zero bits. The sender searches for the proof by varying a field that
changes the txid; on average 64 attempts. One attempt takes about 2 ms on a desktop or server CPU, so a
proof takes about 0.1 s there; on slow phones it can take a few seconds, more for an unlucky transaction. Each
attempt needs 4 MiB of memory, so the cost of the proof cannot be cut by orders of magnitude with
specialised hardware the way a hash-only proof could. Verifying a proof takes one Argon2id run, and
nodes cache the results, so transactions already seen in the mempool are not checked again when a block
arrives. A block of 4,000 never-seen free transactions costs about 8 CPU-seconds to verify, spread over all
cores. Measurements on low-end phones and small nodes under full blocks are still to be published.

The rule is part of consensus: a block containing a free transaction without a valid proof is
invalid. A block may contain at most 4,000 free transactions.

## 4. The priority lane

A transaction that pays at least one base unit per byte is a **priority** transaction and needs no
proof. Priority transactions may use at most 30% of a block's capacity. The rest is reserved for free
transactions, so paying never pushes free users out entirely, while urgent payments still have a way
to be confirmed first.

## 5. Mining and difficulty

Proof of work is double SHA-256 over an 80-byte header. Difficulty follows ASERT (absolutely
scheduled exponentially rising targets) with a one-hour half-life, anchored at the genesis block:
each block's target depends only on how far the chain is ahead of or behind its ideal schedule, which
avoids the oscillations of window-based algorithms. If no block has been found for more than three
hours, the next block may be mined at minimum difficulty, so the chain cannot stall if hash power
leaves suddenly.

AMAGI supports merged mining (AuxPoW, chain ID 333): miners of another SHA-256 chain can secure
AMAGI with the same work, at no extra energy cost.

## 6. The network

Nodes validate every block and transaction in full and relay them peer to peer on port 33333.
Anyone can run a node, mine, or leave at any time. There is no company, foundation or server that
the network depends on.

## 7. Limitations

AMAGI is new. Its security depends on hash power, which a young chain has little of; merged mining
is the main defence. The anti-spam proof makes spam expensive, not impossible: a determined attacker
with many machines can still fill the free lane, at a cost that rises with the work required.
Nodes can raise their own relay requirement (`-freetxpowbits`) without changing consensus. The
software has been tested extensively but has not been audited by an outside party.

## 8. Conclusion

AMAGI is sound money with no toll: a fixed supply, created fairly, and transfers that cost nothing
to anyone who can run a phone.
