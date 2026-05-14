/**
 * Example: Sending BCH to a Reusable Payment Address (paycode).
 *
 * This shows the sender-side flow:
 *   1. Decode the recipient's paycode
 *   2. Pick a designated input from your UTXOs
 *   3. Derive a one-time payment address
 *   4. Use that address as the output in your transaction
 *
 * Run: npx tsx examples/sender.ts
 */
import { hexToBin, secp256k1 } from '@bitauth/libauth';
import {
  decodePaycode,
  isExpired,
  generatePaycode,
  encodePaycode,
  prepareSend,
  selectDesignatedInput,
} from '../src/index.js';

// The recipient publishes their paycode (like a stealth address).
// You'd get this from their profile, invoice, QR code, etc.
const paycodeString = process.argv[2];
if (!paycodeString) {
  console.log('Usage: npx tsx examples/sender.ts <paycode-string>');
  console.log();
  console.log('Example with a demo paycode:');
  demo();
  process.exit(0);
}

const paycode = decodePaycode(paycodeString);
if (isExpired(paycode)) {
  console.error('This paycode has expired.');
  process.exit(1);
}

console.log('Paycode decoded successfully:');
console.log('  Version:', paycode.version === 1 ? 'mainnet' : 'testnet');
console.log('  Prefix size:', paycode.prefixSize, 'bits');
console.log('  Expiry:', paycode.expiry === 0 ? 'none' : new Date(paycode.expiry * 1000).toISOString());

// In a real wallet, you'd use an actual UTXO's private key and outpoint.
// This is a placeholder to show the API shape.
console.log();
console.log('To send, call prepareSend() with one of your UTXOs:');
console.log(`
  const [payment] = prepareSend(paycode, {
    privkey: myUtxoPrivkey,        // 32-byte private key for the UTXO
    outpointTxid: "abcdef...",     // txid of the UTXO
    outpointIndex: 0,              // vout of the UTXO
  });

  // payment.address → one-time CashAddr to use as your tx output
`);

function demo() {
  // Demo keys (NOT for real funds — these are test vectors)
  const scanPrivkey = hexToBin('0000000000000000000000000000000000000000000000000000000000000007');
  const scanPubkey = secp256k1.derivePublicKeyCompressed(scanPrivkey) as Uint8Array;
  const spendPrivkey = hexToBin('000000000000000000000000000000000000000000000000000000000000000d');
  const spendPubkey = secp256k1.derivePublicKeyCompressed(spendPrivkey) as Uint8Array;
  const senderPrivkey = hexToBin('0000000000000000000000000000000000000000000000000000000000000025');

  // Receiver generates a paycode
  const paycode = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 8 });
  const encoded = encodePaycode(paycode);
  console.log('  Demo paycode:', encoded);
  console.log();

  // Sender derives a one-time address
  const txid = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
  const [payment] = prepareSend(paycode, {
    privkey: senderPrivkey,
    outpointTxid: txid,
    outpointIndex: 0,
  });

  console.log('  One-time address:', payment.address);
  console.log('  Child index:', payment.childIndex);
  console.log();
  console.log('  Use this address as the output in your transaction.');
  console.log('  The recipient will detect it by scanning with their scan key.');
}
