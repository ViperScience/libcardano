// Copyright (c) 2022 Viper Science LLC
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.

#include <cardano/transaction.hpp>

// Standard library headers
#include <utility>
#include <variant>

// Third-party library headers
#include <botan/auto_rng.h>
#include <botan/hash.h>
#include <botan/rng.h>
#include <botan/system_rng.h>
#include <cppbor/cppbor.h>
#include <cppbor/cppbor_parse.h>

// Public libcardano headers
#include <cardano/util.hpp>

using namespace cardano;

namespace  // unnammed namespace
{

auto MakeDummyWitness()
    -> std::pair<std::array<uint8_t, 32>, std::array<uint8_t, 64>>
{
    return std::make_pair(
        util::makeRandomByteArray<32>(), util::makeRandomByteArray<64>()
    );
}  // MakeDummyWitness

auto getOutputAmount(const babbage::TransactionOutput& output) -> Coin
{
    return std::visit([](const auto& o) { return o.amount; }, output);
}  // getOutputAmount

auto setOutputAmount(babbage::TransactionOutput& output, Coin amount) -> void
{
    std::visit([amount](auto& o) { o.amount = amount; }, output);
}  // setOutputAmount

}  // namespace

auto babbage::TransactionBuilder::addInput(
    std::span<const uint8_t> id,
    uint64_t index
) -> babbage::TransactionBuilder&
{
    // The input value is unknown so the transaction cannot be auto-balanced.
    this->missing_input_values_ = true;
    return this->addInput(id, index, 0);
}  // babbage::TransactionBuilder::addInput

auto babbage::TransactionBuilder::addInput(
    std::span<const uint8_t> id,
    uint64_t index,
    uint64_t value
) -> babbage::TransactionBuilder&
{
    if (id.size() < 32) throw std::invalid_argument("Not a valid input ID.");
    // transaction_input = [id : transaction_id, index : uint .size 2]
    if (index > 0xFFFF) throw std::invalid_argument("Not a valid input index.");
    this->clearWitnessSet();

    auto input = babbage::TransactionInput();
    std::copy_n(id.begin(), 32, input.transaction_id.begin());
    input.index = index;
    this->tx_.transaction_body.transaction_inputs.insert(std::move(input));
    this->input_total_ += static_cast<int64_t>(value);

    return *this;
}  // babbage::TransactionBuilder::addInput

auto babbage::TransactionBuilder::addOutput(
    const BaseAddress& addr,
    uint64_t amount,
    bool prebabbage
) -> babbage::TransactionBuilder&
{
    this->clearWitnessSet();
    if (prebabbage)
    {
        auto output = babbage::PreBabbageTransactionOutput{};
        output.address = addr.toBytes();
        output.amount = amount;
        this->tx_.transaction_body.transaction_outputs.push_back(output);
    }
    else
    {
        auto output = babbage::PostAlonzoTransactionOutput{};
        output.address = addr.toBytes();
        output.amount = amount;
        this->tx_.transaction_body.transaction_outputs.push_back(output);
    }
    return *this;
}  // babbage::TransactionBuilder::addOutput

auto babbage::TransactionBuilder::addOutput(
    const EnterpriseAddress& addr,
    uint64_t amount,
    bool prebabbage
) -> babbage::TransactionBuilder&
{
    this->clearWitnessSet();
    if (prebabbage)
    {
        auto output = babbage::PreBabbageTransactionOutput{};
        output.address = addr.toBytes();
        output.amount = amount;
        this->tx_.transaction_body.transaction_outputs.push_back(output);
    }
    else
    {
        auto output = babbage::PostAlonzoTransactionOutput{};
        output.address = addr.toBytes();
        output.amount = amount;
        this->tx_.transaction_body.transaction_outputs.push_back(output);
    }
    return *this;
}  // babbage::TransactionBuilder::addOutput

auto babbage::TransactionBuilder::addWithdrawal(
    const RewardsAddress& addr,
    uint64_t amount
) -> babbage::TransactionBuilder&
{
    this->clearWitnessSet();
    this->tx_.transaction_body.withdrawals[addr.toBytes()] = amount;
    this->input_total_ += static_cast<int64_t>(amount);
    return *this;
}  // babbage::TransactionBuilder::addWithdrawal

auto babbage::TransactionBuilder::addStakeRegistrationCertificate(
    const RewardsAddress& addr,
    uint64_t deposit
) -> babbage::TransactionBuilder&
{
    this->clearWitnessSet();

    const auto key_hash = addr.toBytesRaw();

    auto cred = shelley::StakeCredential{};
    cred.type = shelley::StakeCredential::Type::addr_keyhash;
    std::copy_n(key_hash.begin(), KEY_HASH_LENGTH, cred.cred.begin());

    auto cert = babbage::StakeRegistration{};
    cert.stake_credential = cred;

    this->tx_.transaction_body.certificates.emplace_back(std::move(cert));
    this->deposit_total_ += static_cast<int64_t>(deposit);
    return *this;
}  // babbage::TransactionBuilder::addStakeRegistrationCertificate

auto babbage::TransactionBuilder::addStakeDeregistrationCertificate(
    const RewardsAddress& addr
) -> babbage::TransactionBuilder&
{
    this->clearWitnessSet();

    const auto key_hash = addr.toBytesRaw();

    auto cred = shelley::StakeCredential{};
    cred.type = shelley::StakeCredential::Type::addr_keyhash;
    std::copy_n(key_hash.begin(), KEY_HASH_LENGTH, cred.cred.begin());

    auto cert = babbage::StakeDeregistration{};
    cert.stake_credential = cred;

    this->tx_.transaction_body.certificates.emplace_back(std::move(cert));
    // The deposit refund is consumed by the transaction when balancing.
    this->input_total_ += this->key_deposit_;
    return *this;
}  // babbage::TransactionBuilder::addStakeDeregistrationCertificate

auto babbage::TransactionBuilder::addStakeDelegationCertificate(
    const RewardsAddress& addr,
    std::span<const uint8_t, stake_pool::STAKE_POOL_ID_SIZE> pool_id
) -> babbage::TransactionBuilder&
{
    this->clearWitnessSet();

    const auto key_hash = addr.toBytesRaw();

    auto cred = shelley::StakeCredential{};
    cred.type = shelley::StakeCredential::Type::addr_keyhash;
    std::copy_n(key_hash.begin(), KEY_HASH_LENGTH, cred.cred.begin());

    auto cert = babbage::StakeDelegation{};
    cert.stake_credential = cred;
    std::copy_n(
        pool_id.begin(),
        stake_pool::STAKE_POOL_ID_SIZE,
        cert.pool_keyhash.begin()
    );

    this->tx_.transaction_body.certificates.emplace_back(std::move(cert));
    return *this;
}  // babbage::TransactionBuilder::addStakeDelegationCertificate

auto babbage::TransactionBuilder::addPoolRegistrationCertificate(
    PoolRegistration cert,
    uint64_t deposit
) -> babbage::TransactionBuilder&
{
    this->clearWitnessSet();
    this->tx_.transaction_body.certificates.emplace_back(std::move(cert));
    this->deposit_total_ += static_cast<int64_t>(deposit);
    return *this;
}  // babbage::TransactionBuilder::addPoolRegistrationCertificate

auto babbage::TransactionBuilder::addPoolRetirementCertificate(
    PoolRetirement cert
) -> babbage::TransactionBuilder&
{
    this->clearWitnessSet();
    this->tx_.transaction_body.certificates.emplace_back(std::move(cert));
    return *this;
}  // babbage::TransactionBuilder::addPoolRetirementCertificate

auto babbage::TransactionBuilder::setTtl(size_t ttl)
    -> babbage::TransactionBuilder&
{
    this->clearWitnessSet();
    this->tx_.transaction_body.ttl = ttl;
    return *this;
}  // babbage::TransactionBuilder::setTtl

auto babbage::TransactionBuilder::setFee(size_t fee)
    -> babbage::TransactionBuilder&
{
    this->clearWitnessSet();
    this->tx_.transaction_body.fee = fee;
    return *this;
}  // babbage::TransactionBuilder::setTtl

auto babbage::TransactionBuilder::calculateFee(uint32_t numWitnesses)
    -> uint64_t
{
    const auto a = this->min_fee_a_;
    const auto b = this->min_fee_b_;

    // Add dummy vkey witnesses
    this->clearWitnessSet();
    for (uint32_t i = 0; i < numWitnesses; ++i)
    {
        auto [dummy_key, dummy_witness] = MakeDummyWitness();
        this->tx_.transaction_witness_set.vkeywitnesses.push_back(
            {dummy_key, dummy_witness}
        );
    }

    auto calculated_fee = a * this->serialize().size() + b;
    while (calculated_fee != this->tx_.transaction_body.fee)
    {
        this->tx_.transaction_body.fee = calculated_fee;
        calculated_fee = a * this->serialize().size() + b;
    }
    this->clearWitnessSet();

    return calculated_fee;
}  // babbage::TransactionBuilder::calculateFee

auto babbage::TransactionBuilder::totalOutgoing() const -> int64_t
{
    auto total_outputs = this->deposit_total_ +
                         static_cast<int64_t>(this->tx_.transaction_body.fee);
    for (const auto& o : this->tx_.transaction_body.transaction_outputs)
    {
        total_outputs += static_cast<int64_t>(getOutputAmount(o));
    }
    return total_outputs;
}  // babbage::TransactionBuilder::totalOutgoing

auto babbage::TransactionBuilder::minUtxo(
    const babbage::TransactionOutput& output
) const -> int64_t
{
    // The Babbage era minimum lovelace value of an output is proportional to
    // its serialized size plus a constant overhead of 160 bytes (an
    // approximation of the in-memory size of the corresponding UTxO entry).
    const auto output_size = std::visit(
        [](const auto& o) { return o.serializer().encode().size(); }, output
    );
    return static_cast<int64_t>((160 + output_size) * coins_per_utxo_byte_);
}  // babbage::TransactionBuilder::minUtxo

auto babbage::TransactionBuilder::balance(uint32_t numWitnesses, bool force)
    -> babbage::TransactionBuilder&
{
    if (this->missing_input_values_)
    {
        throw std::runtime_error(
            "Cannot balance a transaction with inputs added without value "
            "information."
        );
    }

    auto& outputs = this->tx_.transaction_body.transaction_outputs;
    auto change_added = false;
    constexpr auto max_iter = 100;
    for (auto i = 0;; ++i)
    {
        if (i == max_iter)
        {
            throw std::runtime_error("Unable to balance transaction...");
        }

        // Compute the minimum fee for the current transaction contents. This
        // also sets the fee field in the transaction body.
        this->calculateFee(numWitnesses);
        const int64_t change = this->input_total_ - this->totalOutgoing();
        if (change == 0)
        {
            // We are done, the transaction is balanced.
            break;
        }
        else if (change < 0)  // negative change value
        {
            if (!change_added)
            {
                // There is simply not enough inputs to cover the outputs.
                throw std::runtime_error("Insufficient funds");
            }

            // In this case, we've already added a change output and probably
            // just need to slightly decrease the change output amount to
            // account for a small increase in fees.
            auto& change_output = outputs.back();
            const auto prev_amt =
                static_cast<int64_t>(getOutputAmount(change_output));
            const auto new_amt = prev_amt + change;  // change is negative

            if (new_amt < this->minUtxo(change_output))
            {
                // The change output is no longer viable, remove it. The
                // leftover value will be handled on a later iteration.
                outputs.pop_back();
                change_added = false;
            }
            else
            {
                setOutputAmount(change_output, static_cast<Coin>(new_amt));
            }
        }
        else  // positive change value
        {
            auto added_this_iter = false;
            if (!change_added && !this->change_addr_.empty())
            {
                // Try to add a change output. The transaction will not be
                // balanced yet because the fees need to be re-computed to
                // account for the bytes added by the change output.
                auto tout = babbage::PostAlonzoTransactionOutput{};
                tout.address = this->change_addr_;
                tout.amount = static_cast<Coin>(change);
                auto change_output =
                    babbage::TransactionOutput{std::move(tout)};
                if (change >= this->minUtxo(change_output))
                {
                    outputs.push_back(std::move(change_output));
                    change_added = true;
                    added_this_iter = true;
                }
            }
            if (!added_this_iter && !change_added)
            {
                // The leftover change cannot form a valid change output. We
                // cannot balance the transaction unless we force it to waste
                // the extra lovelace in fees.
                if (!force)
                {
                    throw std::runtime_error(
                        "Unable to balance transaction: the leftover change "
                        "cannot form a valid change output (no change address "
                        "set or change below the minimum UTxO value). Set "
                        "force to true to burn the change as extra fee."
                    );
                }
                const auto forced_fee =
                    this->tx_.transaction_body.fee + static_cast<Coin>(change);
                // Re-compute the minimum fee in case the larger fee value
                // increased the size of the serialized transaction.
                const auto min_fee = this->calculateFee(numWitnesses);
                if (forced_fee < min_fee)
                {
                    throw std::runtime_error("Insufficient funds");
                }
                this->tx_.transaction_body.fee = forced_fee;
                break;  // We are done, the transaction is balanced.
            }
        }
    }
    return *this;
}  // babbage::TransactionBuilder::balance

auto babbage::TransactionBuilder::getID() const -> std::array<uint8_t, 32>
{
    auto txbytes = this->tx_.transaction_body.serialize();

    // Blake2b-SHA256 hash the CBOR encoded transaction body.
    const auto blake2b = Botan::HashFunction::create("Blake2b(256)");
    blake2b->update(txbytes.data(), txbytes.size());
    return util::makeByteArray<32>(blake2b->final());
}  // babbage::TransactionBuilder::getID

auto babbage::TransactionBuilder::makeWitness(const ed25519::PrivateKey& skey)
    -> std::array<uint8_t, ed25519::SIGNATURE_SIZE>
{
    return skey.sign(this->getID());
}  // babbage::TransactionBuilder::makeWitness

auto babbage::TransactionBuilder::makeWitness(
    const bip32_ed25519::PrivateKey& skey
) -> std::array<uint8_t, bip32_ed25519::SIGNATURE_SIZE>
{
    return skey.sign(this->getID());
}  // babbage::TransactionBuilder::makeWitness

auto babbage::TransactionBuilder::sign(const ed25519::PrivateKey& skey)
    -> babbage::TransactionBuilder&
{
    // Create the witness.
    const auto witness = this->makeWitness(skey);

    // Put the public key in a constant size array.
    const auto key = util::makeByteArray<32>(skey.publicKey().bytes());

    // Before updating the transaction witness set, remove any duplicate
    // signatures.
    for (auto it = this->tx_.transaction_witness_set.vkeywitnesses.begin();
         it != this->tx_.transaction_witness_set.vkeywitnesses.end();)
    {
        if (std::get<0>(*it) == key)
        {
            it = this->tx_.transaction_witness_set.vkeywitnesses.erase(it);
        }
        else
        {
            ++it;
        }
    }

    // Add the witness to the transaction witness set.
    this->tx_.transaction_witness_set.vkeywitnesses.push_back({key, witness});

    return *this;
}  // babbage::TransactionBuilder::sign

auto babbage::TransactionBuilder::sign(const bip32_ed25519::PrivateKey& skey)
    -> babbage::TransactionBuilder&
{
    // Create the witness.
    const auto witness = this->makeWitness(skey);

    // Put the public key in a constant size array.
    const auto key = util::makeByteArray<32>(skey.publicKey().bytes());

    // Before updating the transaction witness set, remove any duplicate
    // signatures.
    for (auto it = this->tx_.transaction_witness_set.vkeywitnesses.begin();
         it != this->tx_.transaction_witness_set.vkeywitnesses.end();)
    {
        if (std::get<0>(*it) == key)
        {
            it = this->tx_.transaction_witness_set.vkeywitnesses.erase(it);
        }
        else
        {
            ++it;
        }
    }

    // Add the witness to the transaction witness set.
    this->tx_.transaction_witness_set.vkeywitnesses.push_back({key, witness});

    return *this;
}  // babbage::TransactionBuilder::sign

auto babbage::TransactionBuilder::clearWitnessSet() -> void
{
    if (!this->tx_.transaction_witness_set.vkeywitnesses.empty())
    {
        this->tx_.transaction_witness_set.vkeywitnesses.clear();
    }
}

auto babbage::TransactionBuilder::serialize() const -> std::vector<uint8_t>
{
    return this->tx_.serialize();
}  // babbage::TransactionBuilder::serialize
