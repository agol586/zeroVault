# Wallet address derivation dependency

Run `python3 -B scripts/prepare-dependencies.py` from the repository root. The ignored `upstream` link points to the cached subset of [Trezor Crypto, core/v2.9.4](https://github.com/trezor/trezor-firmware/tree/core/v2.9.4/crypto). The upstream source archive SHA-256 is `a3c9837875d95bffbe2a031c46aa2dad8103fd31fde862bd12204e078e538bcb`. See the upstream LICENSE and file headers for licensing. ZeroVault disables BIP-32 caching and provides the platform CSPRNG for curve blinding. Swift derives a 64-byte seed from the validated BIP-39 phrase. The C adapter rejects any other length, clears the output on failure and wipes the derived private node before returning.

The [file list](../../../scripts/dependencies/trezor.files) limits extraction to the files required for this target. Apply the [local changes](../../../scripts/dependencies/trezor.patch) before checking the prepared tree digest. Retain the [license](LICENSE) and review the following changes when updating the pin.

- Byte and limb operations use explicit widths for big integers, endian conversion, SHA-3 padding, BLAKE counters, Groestl indices and Curve25519 swap flags.
- BIP-32, Base58 and shuffle helpers check lengths before conversion. Address prefixes use one to four bytes. Decimal formatting checks capacity before decrementing the output index and accommodates a full 64-bit chain ID.

Run `sh scripts/test-wallet-sanitizers.sh`. The [check](../../../scripts/test-wallet-sanitizers.sh) rejects implicit 64-to-32-bit narrowing and exercises invalid lengths, maximum carries and buffer boundaries under sanitizers. Its digest covers 256 mock seeds from the pinned implementation, one `ETH SOL BTC` line per seed terminated by LF. Reproduce the digest against the pinned sources before changing it. [WalletTests](../../Tests/VaultCoreTests/WalletTests.swift) independently checks fixed mainnet vectors.
