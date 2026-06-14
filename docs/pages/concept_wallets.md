@page concept-wallets Wallets

A Cardano wallet is, at its core, a hierarchy of keys deterministically derived from a single root secret, plus the addresses computed from those keys. The root secret is typically recorded as a mnemonic seed phrase, which allows the entire wallet — every key and every address — to be recovered from a list of words. This page describes the three building blocks as implemented in libcardano: keys, addresses, and mnemonics.

@subsection subsection-keys Keys

Cardano wallet keys are [BIP32-Ed25519](https://input-output-hk.github.io/adrestia/static/Ed25519_BIP.pdf) keys (also called extended Ed25519 keys). These behave like ordinary Ed25519 signing keys but additionally carry a 32-byte *chain code*, which enables hierarchical-deterministic (HD) child key derivation in the style of Bitcoin's BIP32. An extended private key is 96 bytes (64-byte extended key + 32-byte chain code) and an extended public key is 64 bytes (32-byte public key + 32-byte chain code). Signatures produced by these keys are standard 64-byte Ed25519 signatures.

Child keys are derived from a parent key and a 32-bit index. Two classes of indexes exist:

* **Hardened** (index ≥ 0x80000000, written with an `H` or `'` suffix): the child can only be derived from the *private* parent key.
* **Non-hardened** (index < 0x80000000): the child *public* key can be derived from the parent public key alone. This is what allows a wallet to generate fresh receiving addresses without access to any private key material.

[CIP-1852](https://cips.cardano.org/cips/cip1852/) defines the standard derivation path for Shelley-era wallets:

    m / 1852H / 1815H / accountH / role / index

* `1852H` — the purpose (the CIP number, distinguishing Shelley wallets from BIP44-style `44H` Byron wallets).
* `1815H` — the coin type registered for ADA (Ada Lovelace's birth year).
* `accountH` — the account index, hardened, normally starting at `0H`.
* `role` — `0` for external (payment) addresses, `1` for internal (change) addresses, and `2` for the staking key.
* `index` — the address index within the role.

In libcardano these keys are implemented by `cardano::bip32_ed25519::PrivateKey` and `cardano::bip32_ed25519::PublicKey` (header `<cardano/bip32_ed25519.hpp>`), built on the Ed25519 primitives of the [Cardano fork of libsodium](https://github.com/IntersectMBO/libsodium). Both key types provide a `deriveChild` method; the `HardenIndex` helper converts a soft index into its hardened form. Two derivation modes are supported: `DerivationMode::V2` (the default, used by Shelley-era Icarus-style wallets) and `DerivationMode::V1` (the legacy scheme used by Byron-era Daedalus wallets). Private keys may also be encrypted at rest with a password (`PrivateKey::encrypt` / `EncryptedPrivateKey::decrypt`), using the same scheme as the Daedalus wallet.

@subsection subsection-address Addresses

Shelley-era addresses are defined by [CIP-19](https://cips.cardano.org/cips/cip19/). An address consists of a single *header byte* followed by the payload. The high nibble of the header encodes the address type and the low nibble encodes the network ID (`0` for testnets, `1` for mainnet). The payload is built from 28-byte `blake2b_224` hashes of public key bytes (or script bytes), never from the keys themselves.

The address types relevant to wallets are:

* **Base address** — contains both a payment key hash and a stake key hash. Funds at the address are spent with the payment key, while the stake part determines which staking account the funds are delegated under. This is the standard wallet receiving address (`addr1...`).
* **Enterprise address** — contains only a payment key hash, with no staking part. Funds held at an enterprise address do not participate in stake delegation. Useful for exchanges or other entities that must not take part in staking.
* **Pointer address** — like an enterprise address but with a *chain pointer* in place of the stake key hash: a `(slot, transaction index, certificate index)` triple that points to a stake key registration certificate on-chain.
* **Rewards (stake) address** — contains the stake key hash only (`stake1...`). This is the account to which staking rewards are paid and which appears in delegation certificates; it is not used in transaction outputs directly.

Shelley addresses are displayed using [Bech32](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki) encoding with the human-readable prefixes defined in [CIP-5](https://cips.cardano.org/cips/cip5/) (`addr`, `addr_test`, `stake`, `stake_test`). Byron-era *bootstrap addresses* are a separate, older format: a CBOR-encoded structure (containing the key derivation payload, address attributes, and a CRC32 checksum) displayed in Base58 (`Ae2...`/`DdzFF...`). See @ref concept-encodings for more on the encodings.

libcardano provides `cardano::BaseAddress`, `cardano::EnterpriseAddress`, `cardano::RewardsAddress`, and `cardano::ByronAddress` in `<cardano/address.hpp>`. The Shelley-era types are constructed from BIP32-Ed25519 public keys via `fromKeys`/`fromKey` factory methods (which perform the `blake2b_224` hashing internally) or parsed from an encoded string via `fromBech32`, and can be serialized back to raw bytes or Bech32.

@subsection subsection-mnemonic Mnemonic

Wallet root keys are generated from a *mnemonic seed phrase* as specified by [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki). A mnemonic encodes random entropy as a sequence of words from a fixed 2048-word dictionary: each word contributes 11 bits, and the final word includes a checksum (the first bits of the SHA-256 hash of the entropy). Cardano wallets conventionally use 24-word phrases (256 bits of entropy + 8 checksum bits), though 12 and 15-word phrases are also common.

[CIP-3](https://cips.cardano.org/cips/cip3/) defines how a master (root) key is produced from the mnemonic. Modern Shelley-era wallets use the **Icarus** scheme: the raw mnemonic *entropy* (not the BIP-39 seed) is fed through PBKDF2-HMAC-SHA512 — with an optional user passphrase as an additional input — and the result is clamped to form the 96-byte BIP32-Ed25519 root private key. Legacy Byron-era Daedalus wallets used a different scheme based on hashing the serialized mnemonic, which libcardano also supports for compatibility.

In libcardano the `cardano::Mnemonic` class (`<cardano/mnemonic.hpp>`) generates new phrases (`Mnemonic::generate`), validates checksums, and converts a phrase back to its entropy or seed. A root key is obtained from a mnemonic via `bip32_ed25519::PrivateKey::fromMnemonic` (Icarus, with an optional passphrase overload) or `fromMnemonicByron` (legacy Daedalus). From that root key, the full CIP-1852 hierarchy of account keys, payment keys, and stake keys described above can be derived.
