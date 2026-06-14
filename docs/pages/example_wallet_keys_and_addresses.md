@page example-wallet-keys-and-addresses Wallet Keys and Addresses

This example demonstrates the basic wallet workflow: create (or restore) a mnemonic seed phrase, derive the root key and the [CIP-1852](https://cips.cardano.org/cip/CIP-1852) account keys from it, and build the payment and rewards addresses. See @ref concept-wallets for background on the concepts used here. A runnable version of this example is located in the repository at `examples/wallet_keys_and_addresses/`.

@cpp
#include <iostream>
#include <cardano/cardano.hpp>

auto main() -> int
{
    // Generate a fresh 24-word seed phrase. To restore an existing wallet
    // instead, construct the mnemonic from the phrase:
    //   auto mn = cardano::Mnemonic(seed_phrase, cardano::BIP39Language::English);
    const auto mn = cardano::Mnemonic::generate(24);
    for (const auto& word : mn.w()) std::cout << word << " ";
    std::cout << std::endl;

    // Derive the root private key from the mnemonic (Icarus scheme).
    const auto root_xsk = cardano::bip32_ed25519::PrivateKey::fromMnemonic(mn);

    // Derive the first account: m/1852H/1815H/0H
    using cardano::bip32_ed25519::HardenIndex;
    const auto account_xsk = root_xsk.deriveChild(HardenIndex(1852))
                                 .deriveChild(HardenIndex(1815))
                                 .deriveChild(HardenIndex(0));

    // Derive the first payment key (role 0) and the stake key (role 2).
    const auto payment_xsk = account_xsk.deriveChild(0).deriveChild(0);
    const auto stake_xsk = account_xsk.deriveChild(2).deriveChild(0);

    // Build the wallet receiving address (payment + stake key hashes) and
    // the rewards (stake) address.
    const auto base_addr = cardano::BaseAddress::fromKeys(
        cardano::NetworkID::mainnet,
        payment_xsk.publicKey(),
        stake_xsk.publicKey()
    );
    const auto rewards_addr = cardano::RewardsAddress::fromKey(
        cardano::NetworkID::mainnet, stake_xsk.publicKey()
    );

    std::cout << "Address: " << base_addr.toBech32() << std::endl;
    std::cout << "Rewards: " << rewards_addr.toBech32() << std::endl;

    // Because the chain code supports non-hardened public derivation, fresh
    // receiving addresses can be generated from the account public key alone
    // (no private key material required) - this is how watch-only wallets
    // work.
    const auto account_xvk = account_xsk.publicKey();
    const auto payment_xvk_1 = account_xvk.deriveChild(0).deriveChild(1);
    const auto stake_xvk = account_xvk.deriveChild(2).deriveChild(0);
    const auto next_addr = cardano::BaseAddress::fromKeys(
        cardano::NetworkID::mainnet, payment_xvk_1, stake_xvk
    );
    std::cout << "Next:    " << next_addr.toBech32() << std::endl;

    return 0;
}
@endcpp

The program prints the generated seed phrase followed by the wallet's first receiving address (`addr1...`), its rewards address (`stake1...`), and a second receiving address derived from the account public key alone. Because the mnemonic is randomly generated, every run produces a different wallet; a sample run looks like:

@code{.txt}
muffin clutch coyote ahead upper dune parent orbit portion forest list will scan cinnamon provide travel film lemon usual leave space gaze lady park
Address: addr1q8m659sl9zhum9v2nr734ldldcd5x40c2w7ysy3rm9qu0a6955x6qnywstgjmaxv6gu3nalz0v55jqhafyee0sgzmtzsl2znea
Rewards: stake1u9z62rdqfj8g95fd7nxdywge7l38k22fqt75jvuhcypd43g3rhmqe
Next:    addr1q9c63srjq37zxwn50jdd0rtk0nnys9xmd94w90zwp786jv2955x6qnywstgjmaxv6gu3nalz0v55jqhafyee0sgzmtzs0gc4uz
@endcode

Note that all receiving addresses share the same stake key, so funds sent to any of them are delegated under the same staking account — this is what groups a set of addresses into one wallet.
