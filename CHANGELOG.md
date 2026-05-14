# Changelog

## 1.0.0 (2026-02-14)

Initial stable release.

### Features

- **Paycode generation, encoding, and decoding** — P2PKH paycodes (versions 1/5) with configurable prefix size and optional expiry
- **Sender flow** — `prepareSend()` derives one-time payment addresses from a static paycode via ECDH + CKDpub
- **Receiver scanning** — Fulcrum-backed primary path (`tryTransaction`) and self-scan fallback (`scanTransaction`) with prefix matching
- **Spending key derivation** — `deriveSpendingKey()` recovers the private key for matched one-time addresses
- **HD wallet integration** — `deriveRpaKeys()` derives scan/spend keypairs from a BIP44 account node (chain 2, indices 0/1)
- **Prefix grinding** — optional `@noble/secp256k1` peer dependency for signature grinding to match paycode prefixes
- **Transaction parsing** — handles both Fulcrum verbose JSON and raw hex formats
- **Mainnet and testnet** — `paycode:` and `paycodetest:` prefixes with automatic address prefix selection
- **Interop tested** — validated against Electron Cash reference implementation vectors including 257-bit overflow edge case
