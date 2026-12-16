// Copyright (c) 2026 The AMAGI developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/pq/pqsig.h>
#include <core_io.h>
#include <key_io.h>
#include <policy/antispam.h>
#include <rpc/util.h>
#include <script/interpreter.h>
#include <util/moneystr.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/rpc/util.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>

#include <univalue.h>

#include <algorithm>

namespace wallet {

RPCMethod sendfree();

static uint8_t ParsePQAlg(const UniValue& v)
{
    const std::string name{v.isNull() ? "falcon512" : v.get_str()};
    if (name == "falcon512" || name == "falcon") return static_cast<uint8_t>(pq::Alg::FALCON512);
    if (name == "mldsa44" || name == "mldsa" || name == "dilithium") return static_cast<uint8_t>(pq::Alg::MLDSA44);
    if (name == "hybrid") return static_cast<uint8_t>(pq::Alg::HYBRID);
    throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Unknown algorithm '%s' (use falcon512, mldsa44 or hybrid)", name));
}

RPCMethod getnewpqaddress()
{
    return RPCMethod{
        "getnewpqaddress",
        "AMAGI: returns a new post-quantum address (witness version 2).\n"
        "falcon512: smallest signatures (fast, cheapest to spend). mldsa44: NIST FIPS 204 standard.\n"
        "hybrid: needs BOTH a Falcon and an ML-DSA signature, so it stays safe even if one of the two is ever broken.\n"
        "The keys are derived from this wallet's own keys: backups and encryption protect them like the others.\n",
        {
            {"label", RPCArg::Type::STR, RPCArg::Default{""}, "The label name for the address."},
            {"algorithm", RPCArg::Type::STR, RPCArg::Default{"falcon512"}, "falcon512, mldsa44 or hybrid"},
        },
        RPCResult{RPCResult::Type::STR, "address", "The new post-quantum AMAGI address"},
        RPCExamples{HelpExampleCli("getnewpqaddress", "") + HelpExampleCli("getnewpqaddress", "\"savings\" hybrid")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;
            const std::string label{LabelFromValue(request.params[0])};
            const uint8_t alg{ParsePQAlg(request.params[1])};
            auto dest{pwallet->GetNewAmagiPQDestination(alg, /*internal=*/false, label)};
            if (!dest) throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(dest).original);
            return EncodeDestination(*dest);
        },
    };
}

RPCMethod getpqinfo()
{
    return RPCMethod{
        "getpqinfo",
        "AMAGI: post-quantum status of this wallet.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "activation_height", "Block from which post-quantum outputs are enforced"},
                {RPCResult::Type::BOOL, "active", "Whether the next block enforces them"},
                {RPCResult::Type::NUM, "keys", "Post-quantum keys in the wallet (including unused ones kept ready)"},
                {RPCResult::Type::STR_AMOUNT, "pq_balance", "Spendable balance on post-quantum keys"},
                {RPCResult::Type::STR_AMOUNT, "legacy_balance", "Spendable balance on pre-quantum keys"},
                {RPCResult::Type::NUM, "legacy_coins", "Number of pre-quantum coins (migratetopq moves them)"},
            }},
        RPCExamples{HelpExampleCli("getpqinfo", "")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;
            CWallet& wallet{*pwallet};
            wallet.BlockUntilSyncedToCurrentChain();
            LOCK(wallet.cs_wallet);
            const int act{wallet.chain().amagiPQHeight()};
            const std::optional<int> h{wallet.chain().getHeight()};
            CAmount pq_bal{0}, legacy_bal{0};
            int legacy_n{0};
            const CCoinControl cc; // AvailableCoins expects one (it reads the transaction version from it)
            for (const COutput& out : AvailableCoins(wallet, &cc).All()) {
                if (wallet.GetAmagiPQEntry(out.txout.scriptPubKey)) {
                    pq_bal += out.txout.nValue;
                } else {
                    legacy_bal += out.txout.nValue;
                    ++legacy_n;
                }
            }
            UniValue r(UniValue::VOBJ);
            r.pushKV("activation_height", act);
            r.pushKV("active", h && *h + 1 >= act);
            r.pushKV("keys", static_cast<int64_t>(wallet.AmagiPQKeyCount()));
            r.pushKV("pq_balance", ValueFromAmount(pq_bal));
            r.pushKV("legacy_balance", ValueFromAmount(legacy_bal));
            r.pushKV("legacy_coins", legacy_n);
            return r;
        },
    };
}

RPCMethod migratetopq()
{
    return RPCMethod{
        "migratetopq",
        "AMAGI: move every confirmed pre-quantum coin of this wallet to new post-quantum addresses of the same wallet,\n"
        "with free transactions (no fee). Coins too young for a free transaction are left for a later run.\n"
        "Moving coins to post-quantum keys is never charged the extra work that old keys get over time.\n",
        {
            {"algorithm", RPCArg::Type::STR, RPCArg::Default{"falcon512"}, "falcon512, mldsa44 or hybrid"},
            {"dry_run", RPCArg::Type::BOOL, RPCArg::Default{false}, "Only report what would be moved"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::ARR, "transactions", "", {{RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::STR_HEX, "txid", /*optional=*/true, "Transaction id (absent in a dry run)"},
                    {RPCResult::Type::STR, "address", /*optional=*/true, "Post-quantum address that received the coins"},
                    {RPCResult::Type::STR_AMOUNT, "amount", "Amount moved"},
                    {RPCResult::Type::NUM, "inputs", "Coins moved"},
                }}}},
                {RPCResult::Type::ARR, "errors", "", {{RPCResult::Type::STR, "", "Why a group of coins was not moved this time"}}},
                {RPCResult::Type::STR_AMOUNT, "moved", "Total moved (or that would be moved)"},
            }},
        RPCExamples{HelpExampleCli("migratetopq", "") + HelpExampleCli("migratetopq", "hybrid")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;
            CWallet& wallet{*pwallet};
            wallet.BlockUntilSyncedToCurrentChain();
            const uint8_t alg{ParsePQAlg(request.params[0])};
            const bool dry_run{request.params[1].isNull() ? false : request.params[1].get_bool()};
            {
                const std::optional<int> h{wallet.chain().getHeight()};
                if (!h || *h + 1 < wallet.chain().amagiPQHeight()) {
                    throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Post-quantum outputs are enforced from block %d; nothing to do yet", wallet.chain().amagiPQHeight()));
                }
            }
            if (!dry_run) EnsureWalletIsUnlocked(wallet);

            // Confirmed native segwit coins that are not post-quantum, largest first.
            std::vector<COutput> coins;
            {
                LOCK(wallet.cs_wallet);
                CCoinControl cc;
                cc.m_min_depth = 1;
                for (const COutput& out : AvailableCoins(wallet, &cc).All()) {
                    int wv;
                    std::vector<unsigned char> wp;
                    if (wallet.GetAmagiPQEntry(out.txout.scriptPubKey)) continue;
                    if (!out.txout.scriptPubKey.IsWitnessProgram(wv, wp)) continue; // free transactions need witness inputs
                    coins.push_back(out);
                }
            }
            std::sort(coins.begin(), coins.end(), [](const COutput& a, const COutput& b) { return a.txout.nValue > b.txout.nValue; });

            // Groups that fit a free transaction (one post-quantum output; ~151 bytes per input once signed).
            static constexpr size_t MAX_INPUTS{55};
            UniValue txs(UniValue::VARR), errors(UniValue::VARR);
            CAmount moved{0};
            for (size_t start{0}; start < coins.size(); start += MAX_INPUTS) {
                const size_t end{std::min(coins.size(), start + MAX_INPUTS)};
                CAmount total{0};
                UniValue inputs(UniValue::VARR);
                for (size_t i{start}; i < end; ++i) {
                    total += coins[i].txout.nValue;
                    UniValue in(UniValue::VOBJ);
                    in.pushKV("txid", coins[i].outpoint.hash.GetHex());
                    in.pushKV("vout", static_cast<int>(coins[i].outpoint.n));
                    inputs.push_back(std::move(in));
                }
                UniValue item(UniValue::VOBJ);
                item.pushKV("amount", ValueFromAmount(total));
                item.pushKV("inputs", static_cast<int>(end - start));
                if (dry_run) {
                    moved += total;
                    txs.push_back(std::move(item));
                    continue;
                }
                auto dest{wallet.GetNewAmagiPQDestination(alg, /*internal=*/false, "post-quantum")};
                if (!dest) {
                    errors.push_back(util::ErrorString(dest).original);
                    break;
                }
                const std::string addr{EncodeDestination(*dest)};
                JSONRPCRequest req{request};
                req.strMethod = "sendfree";
                UniValue outputs(UniValue::VOBJ);
                outputs.pushKV(addr, ValueFromAmount(total));
                UniValue options(UniValue::VOBJ);
                options.pushKV("inputs", std::move(inputs));
                options.pushKV("comment", "moved to a post-quantum address");
                req.params = UniValue(UniValue::VARR);
                req.params.push_back(std::move(outputs));
                req.params.push_back(std::move(options));
                try {
                    const UniValue res{sendfree().HandleRequest(req)};
                    item.pushKV("txid", res.find_value("txid"));
                    item.pushKV("address", addr);
                    moved += total;
                    txs.push_back(std::move(item));
                } catch (const UniValue& e) {
                    errors.push_back(strprintf("%s (%d coins, %s): %s", addr, end - start, FormatMoney(total), e.find_value("message").getValStr()));
                }
            }
            UniValue r(UniValue::VOBJ);
            r.pushKV("transactions", std::move(txs));
            r.pushKV("errors", std::move(errors));
            r.pushKV("moved", ValueFromAmount(moved));
            return r;
        },
    };
}

} // namespace wallet
