# bch-rpa Wallet Integration Guide

## Key Derivation

RPA uses two keypairs: **scan** (for detecting payments) and **spend** (for deriving one-time addresses).

### HD Convention: Chain 2

Standard BIP44 BCH wallets use chain 0 (receive) and chain 1 (change). RPA extends this with **chain 2**:

```
m/44'/145'/account'/2/0  →  scan key
m/44'/145'/account'/2/1  →  spend key
```

Use `deriveRpaKeys()` with the wallet's HD account node:

```typescript
import { deriveRpaKeys, generatePaycode, encodePaycode } from 'bch-rpa';

// accountNode = the HD node at m/44'/145'/0' (from your wallet's HD tree)
const { scanPrivkey, scanPubkey, spendPrivkey, spendPubkey } = deriveRpaKeys(accountNode);

// Generate and encode a paycode for sharing
const paycode = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 8 });
const encoded = encodePaycode(paycode); // "paycode:q..."
```

## Send Flow

Sending BCH to an RPA paycode:

1. **Decode the paycode** from the recipient's string
2. **Check expiry** before proceeding
3. **Select a designated UTXO** — one of the sender's inputs provides ECDH key material
4. **Derive the one-time payment address** via `prepareSend()`
5. **Build the transaction** with the derived `.address` as the output
6. **Optionally grind** the designated input's signature to match the paycode prefix

```typescript
import { decodePaycode, isExpired, prepareSend, selectDesignatedInput } from 'bch-rpa';

const paycode = decodePaycode('paycode:q...');

if (isExpired(paycode)) {
  throw new Error('Paycode has expired');
}

// Pick which input will be the designated input
const designatedIdx = selectDesignatedInput(myUtxos.length);
const utxo = myUtxos[designatedIdx];

// Derive one-time payment address
const [payment] = prepareSend(paycode, {
  privkey: utxo.privkey,
  outpointTxid: utxo.txid,
  outpointIndex: utxo.vout,
});

// Use payment.address as the transaction output
// Build and sign the transaction normally
```

## Receive Flow

Detecting incoming RPA payments:

1. **Register your prefix** with a Fulcrum server via `blockchain.rpa.get_history`
2. **Poll for new transactions** matching your prefix
3. **Parse each candidate transaction** to extract inputs and outputs
4. **Trial-decrypt** with `tryTransaction()` to find matches
5. **Store matches** — save `sharedSecret` and `inputIndex` for spending later
6. **Spend** using `deriveSpendingKey()` to get the private key for each matched output

```typescript
import {
  parseVerboseTransaction,
  tryTransaction,
  deriveSpendingKey,
  getScanPrefix,
  generatePaycode,
} from 'bch-rpa';

// Get prefix for Fulcrum registration
const paycode = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 8 });
const prefix = getScanPrefix(paycode); // e.g. "5c" (2 hex chars for prefixSize=8)

// For each candidate tx from Fulcrum:
const rpaTx = parseVerboseTransaction(verboseTxFromElectrum);
const matches = tryTransaction(rpaTx, scanPrivkey, spendPubkey);

for (const match of matches) {
  // Derive spending key for each matched output
  for (let i = 0; i < match.outputIndices.length; i++) {
    const spendingKey = deriveSpendingKey(spendPrivkey, match.sharedSecret, i);
    // spendingKey is a 32-byte private key that controls match.addresses[i]
  }
}
```

## Fulcrum RPA Methods

Fulcrum (v1.10+) provides two RPA-specific Electrum protocol methods:

### `blockchain.rpa.get_history(prefix, from_height, to_height)`

Returns confirmed transactions whose first input's serialized data (double-SHA256) matches the given prefix.

- `prefix` — hex string (1-4 chars, matching prefixSize/4)
- `from_height` — start block height (inclusive)
- `to_height` — end block height (inclusive), or -1 for chain tip

Response: `[{ tx_hash: string, height: number }, ...]`

### `blockchain.rpa.get_mempool(prefix)`

Same as `get_history` but for unconfirmed transactions in the mempool.

- `prefix` — hex string

Response: `[{ tx_hash: string, height: 0 }, ...]`

## Testnet

Testnet paycodes use version 5 and the `paycodetest:` prefix. All address derivation automatically uses the `bchtest:` prefix when:

- `generatePaycode()` is called with `{ testnet: true }`
- `prepareSend()` detects `paycode.version === 5`
- Scan functions receive `testnet: true`

```typescript
// Testnet paycode
const paycode = generatePaycode(scanPubkey, spendPubkey, { testnet: true });
const encoded = encodePaycode(paycode); // "paycodetest:q..."

// Send — testnet addresses derived automatically
const [payment] = prepareSend(paycode, designatedInput);
// payment.address starts with "bchtest:q..."

// Scan — pass testnet=true
const matches = tryTransaction(tx, scanPrivkey, spendPubkey, true);
```

## Grinding

Prefix grinding produces a signature whose serialized input's double-SHA256 matches the paycode's scan prefix. This enables Fulcrum to efficiently filter candidate transactions.

### When to grind

- `prefixSize === 0` — no grinding needed (Fulcrum returns all transactions)
- `prefixSize === 4` — 1 hex char, ~16 iterations average
- `prefixSize === 8` — 2 hex chars, ~256 iterations average
- `prefixSize === 12` — 3 hex chars, ~4,096 iterations average
- `prefixSize === 16` — 4 hex chars, ~65,536 iterations average

### Peer dependency

Grinding requires `@noble/secp256k1` as a peer dependency because libauth's signing is deterministic (RFC6979). The noble library's `extraEntropy` option produces different valid signatures per attempt.

```bash
npm install @noble/secp256k1
```

### Usage

```typescript
import { isGrindingAvailable, grindPrefix } from 'bch-rpa';

if (await isGrindingAvailable()) {
  const result = await grindPrefix(
    paycode,
    designatedInput.privkey,
    sigHash,                      // 32-byte sighash for the designated input
    (sig) => buildSerializedInput(sig), // your callback to build serialized input bytes
    1_000_000,                    // max iterations (default)
  );

  if (result) {
    // result.signature — 64-byte compact signature (r || s)
    // result.iterations — how many attempts it took
    // Use this signature in the designated input's scriptSig
  }
}
```

The `serializeInput` callback receives a 64-byte compact signature (r || s) and must return the full serialized input bytes (outpoint + scriptSig). The grinding loop hashes these bytes with double-SHA256 and compares the leading hex characters against the paycode's scan prefix.

**Important:** The compact signature must be DER-encoded with a sighash byte appended before embedding in the scriptSig. This library does NOT handle DER encoding — your callback is responsible for the conversion. A typical P2PKH scriptSig is: `<push DER_sig + 0x41> <push compressed_pubkey>`.
