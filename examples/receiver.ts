/**
 * Example: Receiving BCH via Reusable Payment Addresses.
 *
 * This shows the receiver-side flow:
 *   1. Generate a paycode from your scan + spend keypairs
 *   2. Share the paycode publicly
 *   3. Scan incoming transactions for payments to you
 *   4. Derive spending keys for matched outputs
 *
 * Run: npx tsx examples/receiver.ts
 */
import { hexToBin, secp256k1 } from '@bitauth/libauth';
import {
  generatePaycode,
  encodePaycode,
  getScanPrefix,
  prepareSend,
  tryTransaction,
  deriveSpendingKey,
  type RpaScanTransaction,
} from '../src/index.js';

// --- Step 1: Generate your paycode ---

// In a real wallet, these come from HD derivation:
//   scan  = m/44'/145'/0'/2/0
//   spend = m/44'/145'/0'/2/1
// See deriveRpaKeys() for the HD helper.
const scanPrivkey = hexToBin('0000000000000000000000000000000000000000000000000000000000000007');
const scanPubkey = secp256k1.derivePublicKeyCompressed(scanPrivkey) as Uint8Array;
const spendPrivkey = hexToBin('000000000000000000000000000000000000000000000000000000000000000d');
const spendPubkey = secp256k1.derivePublicKeyCompressed(spendPrivkey) as Uint8Array;

const paycode = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 8 });
const encoded = encodePaycode(paycode);
const prefix = getScanPrefix(paycode);

console.log('=== Receiver Setup ===');
console.log('Paycode:', encoded);
console.log('Scan prefix:', prefix, `(${paycode.prefixSize} bits)`);
console.log();

// --- Step 2: Simulate a sender payment ---

const senderPrivkey = hexToBin('0000000000000000000000000000000000000000000000000000000000000025');
const senderPubkey = secp256k1.derivePublicKeyCompressed(senderPrivkey) as Uint8Array;
const txid = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

const [payment] = prepareSend(paycode, {
  privkey: senderPrivkey,
  outpointTxid: txid,
  outpointIndex: 0,
});

console.log('=== Sender Creates Payment ===');
console.log('One-time address:', payment.address);
console.log();

// --- Step 3: Scan for the payment ---

// In a real wallet, you'd get this from Fulcrum via:
//   blockchain.rpa.get_history(prefix, fromHeight, toHeight)
//   blockchain.transaction.get(txid, true)  →  parseVerboseTransaction()
//
// Here we construct a mock transaction matching what the sender created.
const mockTx: RpaScanTransaction = {
  txid: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
  inputs: [
    {
      pubkey: senderPubkey,
      serializedInput: new Uint8Array(0), // Not needed for Fulcrum-backed scanning
      outpointTxid: txid,
      outpointIndex: 0,
    },
  ],
  outputs: [
    { address: payment.address, value: 100000n }, // 0.001 BCH
  ],
};

const matches = tryTransaction(mockTx, scanPrivkey, spendPubkey);

console.log('=== Scan Results ===');
if (matches.length === 0) {
  console.log('No payments found.');
} else {
  for (const match of matches) {
    console.log('Payment found!');
    console.log('  Input index:', match.inputIndex);
    console.log('  Output indices:', match.outputIndices);
    console.log('  Addresses:', match.addresses);

    // --- Step 4: Derive spending key ---
    const key = deriveSpendingKey(spendPrivkey, match.sharedSecret, 0);
    console.log('  Spending key derived:', key.length, 'bytes');
    console.log('  (Use this private key to sign a transaction spending the output)');
  }
}
