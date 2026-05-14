# bch-rpa

TypeScript library for Bitcoin Cash [Reusable Payment Addresses](https://github.com/imaginaryusername/Reusable_specs/blob/master/reusable_addresses.md). Derive unique one-time addresses from a single static paycode — no address reuse, no interaction required between sender and receiver.

Built on [`@bitauth/libauth`](https://github.com/bitauth/libauth). Zero other runtime dependencies.

## Install

```bash
npm install bch-rpa
```

## Quick Start

### Generate a paycode (receiver)

```typescript
import { generatePaycode, encodePaycode, getScanPrefix } from 'bch-rpa';

const paycode = generatePaycode(scanPubkey, spendPubkey);
const paycodeString = encodePaycode(paycode);
// → "paycode:qr2z5lqa..."

// Share this publicly (website, social profile, QR code, etc.)
// Anyone can derive fresh one-time addresses from it
// Only you can detect and spend the resulting payments
```

### Send to a paycode (sender)

```typescript
import { decodePaycode, prepareSend } from 'bch-rpa';

const paycode = decodePaycode("paycode:qr2z5lqa...");

// Pick one of your transaction inputs as the designated input
const [address] = prepareSend(paycode, {
  privkey: inputPrivkey,       // 32 bytes
  outpointTxid: "abc123...",   // hex
  outpointIndex: 0,
});

// address.address → "bitcoincash:qp7..."
// Use this as the output in your transaction.
// The other inputs/outputs in your tx are unaffected.
```

### Scan for payments via Fulcrum (receiver — primary path)

Most BCH wallets use [Fulcrum](https://github.com/cculianu/Fulcrum) servers with RPA support. Fulcrum pre-filters transactions by prefix, so the library only needs to do ECDH trial on a small candidate set.

```typescript
import {
  getScanPrefix, parseVerboseTransaction,
  tryTransaction, deriveSpendingKey
} from 'bch-rpa';

// 1. Register your prefix with Fulcrum
const prefix = getScanPrefix(paycode);
// → "a3" (or "" for prefixSize=0)

// 2. Query candidates (your Electrum client)
const candidates = await electrum.request(
  'blockchain.rpa.get_history', prefix, fromHeight, toHeight
);

// 3. Try each candidate
for (const { tx_hash } of candidates) {
  const verboseTx = await electrum.request(
    'blockchain.transaction.get', tx_hash, true
  );
  const tx = parseVerboseTransaction(verboseTx);
  const matches = tryTransaction(tx, scanPrivkey, spendPubkey);

  for (const match of matches) {
    console.log('Payment found:', match.addresses, match.outputIndices);

    // 4. Derive spending key when ready to spend
    const key = deriveSpendingKey(spendPrivkey, match.sharedSecret, 0);
    // Sign your spending transaction with this key
  }
}
```

### Self-scan fallback (no Fulcrum-RPA)

For servers without RPA support. The library does prefix matching locally before ECDH trial.

```typescript
import { parseRawTransaction, scanTransaction } from 'bch-rpa';

const tx = parseRawTransaction(rawTxHex);
const matches = scanTransaction(tx, scanPrivkey, spendPubkey, prefixSize, scanPubkey);
```

## API

### Paycode

| Function | Description |
|----------|-------------|
| `generatePaycode(scanPubkey, spendPubkey, options?)` | Create a paycode from keypairs |
| `encodePaycode(paycode)` | Serialize to `paycode:...` string |
| `decodePaycode(encoded)` | Parse a `paycode:...` string |
| `validatePaycode(paycode)` | Check structure and key validity |
| `getScanPrefix(paycode)` | Hex prefix for Fulcrum registration |
| `isExpired(paycode, now?)` | Check if paycode has expired |

Options: `{ prefixSize?: 0|4|8|12|16, expiry?: number, testnet?: boolean }`

### Sending

| Function | Description |
|----------|-------------|
| `prepareSend(paycode, designatedInput, outputCount?, options?)` | Derive one-time address(es) for a payment |
| `selectDesignatedInput(inputCount)` | Pick a random input index (within first 30) |

### Scanning

| Function | Description |
|----------|-------------|
| `tryTransaction(tx, scanPrivkey, spendPubkey, testnet?)` | ECDH trial on a Fulcrum-filtered candidate |
| `tryTransactions(txs, scanPrivkey, spendPubkey, testnet?)` | Batch version — returns `Map<txid, matches>` |
| `scanTransaction(tx, scanPrivkey, spendPubkey, prefixSize, scanPubkey, testnet?)` | Full scan with prefix matching (non-Fulcrum fallback) |
| `matchesPrefix(serializedInput, scanPubkey, prefixSize)` | Check one input against a prefix |

### Parsing

| Function | Description |
|----------|-------------|
| `parseVerboseTransaction(verboseTx)` | Parse Fulcrum verbose JSON → `RpaScanTransaction` |
| `parseRawTransaction(txHex)` | Parse raw hex → `RpaScanTransaction` |
| `extractPubkeyFromScriptSig(scriptSig)` | Extract compressed pubkey from P2PKH scriptSig |

### Key Derivation

| Function | Description |
|----------|-------------|
| `derivePaymentAddress(spendPubkey, sharedSecret, childIndex?, testnet?)` | Sender-side: derive the one-time address |
| `deriveSpendingKey(spendPrivkey, sharedSecret, childIndex?)` | Receiver-side: derive the private key to spend |
| `computeSharedSecret(privateKey, publicKey, outpointTxid, outpointIndex)` | Low-level ECDH shared secret |
| `deriveRpaKeys(accountNode, options?)` | Derive scan/spend keypairs from a BIP44 HD account node |

### Grinding

| Function | Description |
|----------|-------------|
| `grindPrefix(paycode, inputPrivkey, sigHash, serializeInput, maxIterations?)` | Grind signature for prefix match |
| `isGrindingAvailable()` | Check if `@noble/secp256k1` is installed |

Requires `@noble/secp256k1` as optional peer dependency. Only needed when `prefixSize > 0`.

## Types

```typescript
interface Paycode {
  version: number;           // 1=mainnet, 5=testnet
  prefixSize: number;        // 0, 4, 8, 12, or 16 bits
  scanPubkey: Uint8Array;    // 33 bytes compressed
  spendPubkey: Uint8Array;   // 33 bytes compressed
  expiry: number;            // UNIX timestamp, 0 = no expiry
}

interface RpaPaymentAddress {
  address: string;           // CashAddr
  pubkey: Uint8Array;        // Compressed pubkey
  childIndex: number;        // BIP32 child index (0, 1, 2...)
  sharedSecret: Uint8Array;  // Needed by receiver to derive spending key
}

interface RpaMatch {
  sharedSecret: Uint8Array;
  inputIndex: number;
  outputIndices: number[];   // May match multiple outputs
  addresses: string[];
}

interface RpaScanInput {
  pubkey: Uint8Array | null; // Input's embedded pubkey (null if not P2PKH)
  serializedInput: Uint8Array; // For prefix matching (self-scan only)
  outpointTxid: string;     // Previous tx hash (hex)
  outpointIndex: number;    // Previous output index
}

interface RpaScanOutput {
  address: string;           // CashAddr
  value: bigint;
}

interface RpaScanTransaction {
  txid: string;
  inputs: RpaScanInput[];
  outputs: RpaScanOutput[];
}

interface FulcrumRpaHistoryItem {
  tx_hash: string;
  height: number;
}
```

## Fulcrum-RPA Protocol

The library doesn't make network calls — that's on you. Here's what to call:

| Electrum Method | Purpose |
|-----------------|---------|
| `blockchain.rpa.get_history(prefix, from_height, to_height)` | Get candidate txids matching prefix |
| `blockchain.rpa.get_mempool(prefix)` | Get unconfirmed candidates |
| `server.features()` → `rpa` dict | Check server RPA support |
| `blockchain.transaction.get(txid, true)` | Fetch verbose tx for parsing |

Check `server.features()` first — the `rpa` key contains `prefix_bits_min`, `history_block_limit`, `max_history`, and `starting_height`.

## Architecture

```
Sender                          Receiver
──────                          ────────
decodePaycode()                 generatePaycode() + encodePaycode()
    │                               │
prepareSend()                   getScanPrefix()
    │                               │
    ├─ computeSharedSecret()        ├─ register prefix with Fulcrum
    ├─ derivePaymentAddress()       ├─ query blockchain.rpa.get_history
    │                               ├─ parseVerboseTransaction()
    ▼                               ├─ tryTransaction()
one-time address                    │   ├─ computeSharedSecret()
(use as tx output)                  │   └─ derivePaymentAddress() (to compare)
                                    ▼
                                RpaMatch[]
                                    │
                                deriveSpendingKey()
                                    │
                                    ▼
                                private key for one-time address
```

## What this library does NOT do

- **Networking** — no Electrum/Fulcrum calls. You provide the transport.
- **Transaction building** — derives addresses only. You build, sign, and broadcast.
- **UTXO management** — no coin selection. You pick the designated input.
- **DER encoding** — `grindPrefix` returns 64-byte compact signatures (r||s). Your `serializeInput` callback handles DER encoding + sighash byte.
- **`MAX_CHILD_INDICES = 10`** — the scanner tries child indices 0..9 per input. If you call `prepareSend` with `outputCount > 10`, the extra addresses won't be found by the scanner.

## Examples

Runnable examples in [`examples/`](./examples/):

```bash
npx tsx examples/sender.ts              # Sender flow: decode paycode → derive one-time address
npx tsx examples/receiver.ts            # Receiver flow: generate paycode → scan → derive spending key
npx tsx examples/hd-wallet.ts           # HD wallet integration with deriveRpaKeys()
```

## Compatibility

- **Runtime:** Node.js 18+, modern browsers
- **Module format:** ESM only (`"type": "module"`). Not available as CommonJS.
- **BCH:** Mainnet and testnet paycodes (P2PKH only, v1)
- **Servers:** Any Electrum server for sending. Fulcrum with RPA support for efficient receiving. Non-RPA servers work via self-scan fallback.
- **Wallets:** Works with any libauth-based BCH wallet or application.

## License

MIT
