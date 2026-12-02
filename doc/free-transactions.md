# Sending free transactions (AMAGI)

An AMAGI transaction is in the **priority lane** if its fee is at least its non-witness size in satoshis
(about 1 sat/vB). Anything cheaper is a **free transaction** and is only valid with an anti-spam proof:
Argon2id(txid, salt `AMAGI-antispam-v1`, 4 MiB) must have at least 6 leading zero bits (consensus).
Nodes may require more with `-freetxpowbits` (default 6).

## One command: `sendfree`

```
amagi-cli sendfree '{"amg1q...": 0.5}'
amagi-cli -named sendfree outputs='{"amg1q...": 0.5, "amg1p...": 1}' bits=8 comment="rent"
```

The wallet:

1. funds the transaction at a zero fee rate, using **only native segwit coins** (`amg1q...`, `amg1p...`).
   Legacy and P2SH-wrapped coins are skipped, because their signatures are in the scriptSig and signing would
   change the txid;
2. locks the selected coins while it works;
3. grinds the proof by changing the nSequence of input 0 (bit 31 stays set, the value stays below
   `0xfffffffe`, so the transaction is final and signals replaceability);
4. signs, then checks that the txid did not change and that the proof is valid;
5. submits the transaction to the mempool, then stores it in the wallet. If the mempool rejects it, nothing is stored.

The default proof (6 bits) takes about 64 Argon2id runs, which is well under a second. Each extra bit doubles the work.

Options: `bits`, `comment`, `comment_to`, `change_address`, `change_type`, `minconf`, `include_unsafe`, `avoid_reuse`.
The result has `txid`, `hex`, `fee` (normally 0), `vsize`, `bits`, `pow_bits` (bits achieved), `attempts`,
`milliseconds` and `broadcast`.

**Encrypted wallets** must be unlocked first (`walletpassphrase "..." 60`). If the wallet locks again before
the proof is found, the call fails and nothing is sent.

**Common errors**

* `Insufficient funds (sendfree can only spend native segwit coins ...)`: the wallet has no usable segwit coins.
  Send the coins to one of the wallet's own `amg1q...` addresses first.
* `this would not be a free transaction ...`: change below the dust limit would have gone to the fee, which
  would make the transaction priority lane. Change the amount slightly, or pay a fee with `send` or `sendtoaddress`.
* `the wallet was locked while grinding`: unlock the wallet with a longer timeout and try again.

To make a free transaction faster afterwards, use `bumpfee`. The replacement pays a fee and goes in the priority lane.

## Manual flow (watch-only wallets, external signers, PSBT)

```
createrawtransaction  ->  fundrawtransaction <hex> '{"fee_rate":0}'  ->  grindtxpow <hex> [bits]
  ->  sign (only native segwit inputs!)  ->  sendrawtransaction
```

## Paid sends

`sendtoaddress`, `sendmany` and `send` pay a fee (at least 1 sat/vB, which is always priority lane).
`-fallbackfee` defaults to 1 sat/vB because free transactions give the fee estimator little data.
If `-mintxfee` is set below 1 sat/vB, a paid send that would land in the free lane without a proof is refused
rather than left stuck in the wallet. These RPCs do not accept `fee_rate=0`: use `sendfree`.
