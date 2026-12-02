# AMAGI — Mining & pool integration

This guide is for pool operators and miners integrating AMAGI (AMG). AMAGI is a Bitcoin Core
derivative, so standard SHA-256d tooling applies; the differences are listed up front.

## Key parameters

| | |
|---|---|
| Algorithm | SHA-256d (double SHA-256 over the 80-byte header) |
| Block time | 30 seconds (ASERT retarget, 1 h half-life) |
| Block reward | 4 AMG, halving every 4,207,680 blocks |
| Coinbase maturity | 100 confirmations |
| Address format | bech32 `amg1...` (native segwit), legacy `A...` |
| P2P port | 33333 |
| RPC port | 33332 |
| Merged mining | AuxPoW, chain ID **333** |
| Magic in parent coinbase | `fabe6d6d` + commitment hash (Namecoin convention) |

Reward units: 1 AMG = 100,000,000 base units (satoshis), same as Bitcoin.

## 1. Run a node

```
amagid -daemon -addnode=77.216.157.87:33333
amagi-cli getblockchaininfo
```

For a pool, bind RPC and set credentials in `~/.amagi/amagi.conf`:

```
server=1
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpcuser=amagipool
rpcpassword=<choose-a-strong-password>
# recommended for pools/explorers:
txindex=1
```

Restart after editing the config.

## 2. Solo / direct mining (getblocktemplate)

AMAGI implements the standard `getblocktemplate` / `submitblock` interface. Existing SHA-256d
solo-mining and Stratum pool software works unchanged except for the coin parameters above.

```
amagi-cli getblocktemplate '{"rules":["segwit"]}'
# ... build and solve the 80-byte header, then:
amagi-cli submitblock <hex-of-solved-block>
```

Pool / Stratum notes:
- Pay out to `amg1...` addresses.
- Blocks target 30 s, so expect frequent templates; rebuild on new tip or ~every 10–20 s.
- Coinbase outputs mature after 100 blocks before they can be spent.
- There is no special versioning or extra commitment beyond standard segwit — a Bitcoin-style
  coinbase with the segwit witness commitment is valid.

Quick CPU test (any node, no external hardware):

```
amagi-cli createwallet pool
ADDR=$(amagi-cli -rpcwallet=pool getnewaddress)
amagi-cli generatetoaddress 1 "$ADDR" 100000000   # grinds the header on CPU
```

## 3. Merged mining (AuxPoW)

AMAGI can be merged-mined against any SHA-256d parent chain (e.g. Bitcoin) at no extra energy
cost, using the same interface as Namecoin. Chain ID is **333**.

### RPCs

`createauxblock "<payout-amg-address>"` returns the work:

```
{
  "hash":              "<commit this in the parent coinbase>",
  "chainid":           333,
  "previousblockhash": "...",
  "coinbasevalue":     <satoshis>,
  "bits":              "<compact target>",
  "height":            <n>,
  "target":            "<big-endian target>",
  "_target":           "<little-endian target, as Namecoin returns it>"
}
```

`submitauxblock "<hash>" "<auxpow-hex>"` submits the proof, where `<hash>` is the value from
`createauxblock` and `<auxpow-hex>` is the serialized AuxPoW (parent coinbase tx, parent header,
and the two Merkle branches).

### Flow for a merged-mining pool

1. Call `createauxblock(payout_address)` and take `hash` and `_target`.
2. Insert `fabe6d6d` followed by the 32-byte `hash` into the **parent chain** coinbase
   (the standard Namecoin-style merged-mining tag). If you merge-mine several chains, place
   AMAGI at the slot implied by chain ID 333 in your Merkle tree of aux chains.
3. Mine the parent block as usual. When a solved parent header meets AMAGI's `_target`
   (it does not need to meet the parent chain's own difficulty), build the AuxPoW and call
   `submitauxblock(hash, auxpow_hex)`.
4. A `true` result means AMAGI accepted the block.

Most existing Namecoin-compatible merged-mining stacks (e.g. the standard pool AuxPoW modules)
work by changing only the RPC endpoint, chain ID (333) and payout address format.

### Reproducible merged-mining test (regtest)

You can confirm the AuxPoW path end-to-end on a private regtest chain, no parent chain needed —
the test harness in the source builds a minimal valid AuxPoW:

```
amagid -regtest -txindex=1 -daemon
amagi-cli -regtest createwallet t
A=$(amagi-cli -regtest -rpcwallet=t getnewaddress)
amagi-cli -regtest generatetoaddress 1 "$A" 100000000      # bootstrap
amagi-cli -regtest createauxblock "$A"                     # returns hash/_target/...
# build the AuxPoW committing `hash` and submit:
amagi-cli -regtest submitauxblock "<hash>" "<auxpow-hex>"
amagi-cli -regtest getblockcount                           # increments on success
```

See `src/auxpow.{h,cpp}` for the exact serialization, and `contrib/amagi/` /the project test
scripts for a worked example that constructs and submits a valid AuxPoW.

## 4. Verifying a block you mined

```
amagi-cli getblock <blockhash> 2
```

The `version` field encodes the AuxPoW chain ID when merged-mined (`base | 0x100 | 333<<16`).
A standard solo-mined block uses the normal version with no AuxPoW attached.

## 5. Gotchas

- **Pruned nodes do not serve AuxPoW headers** to peers; run an archival node for a pool.
- **30-second blocks**: keep your template refresh tight and your stale/orphan handling strict.
- **ASERT difficulty** adjusts every block; do not assume a fixed target between blocks.
- The chain is young — hashrate is low, so difficulty is low, but a sudden influx of hashrate
  is absorbed by ASERT within roughly an hour.

Questions, or want a signed reference tarball or a worked AuxPoW example for your stack? Open an
issue or ask in the announcement thread.
