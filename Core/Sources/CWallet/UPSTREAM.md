# Wallet address derivation dependency

The files under `vendor/` are the required subset of [Trezor Crypto, core/v2.9.4](https://github.com/trezor/trezor-firmware/tree/core/v2.9.4/crypto). The upstream source archive SHA-256 is `a3c9837875d95bffbe2a031c46aa2dad8103fd31fde862bd12204e078e538bcb`. See the upstream LICENSE and file headers for licensing. ZeroVault disables BIP-32 caching and provides the platform CSPRNG for curve blinding. The Swift interface takes a BIP-39 phrase and returns public addresses. The C adapter wipes its derived private node on every exit.
