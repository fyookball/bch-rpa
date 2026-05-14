/**
 * Example: HD wallet integration with deriveRpaKeys().
 *
 * Shows how to derive RPA scan/spend keypairs from a BIP44 HD wallet
 * using the chain 2 convention:
 *   m/44'/145'/0'/2/0  →  scan key
 *   m/44'/145'/0'/2/1  →  spend key
 *
 * Run: npx tsx examples/hd-wallet.ts
 */
import {
  generateHdPrivateNode,
  deriveHdPath,
} from '@bitauth/libauth';
import {
  deriveRpaKeys,
  generatePaycode,
  encodePaycode,
  getScanPrefix,
} from '../src/index.js';

// Generate a fresh HD wallet (in a real wallet, you'd load from a stored seed)
const { hdPrivateNode } = generateHdPrivateNode();

// Derive the BIP44 BCH account node: m/44'/145'/0'
const accountNode = deriveHdPath(hdPrivateNode, "m/44'/145'/0'");
if (typeof accountNode === 'string') {
  console.error('Failed to derive account node:', accountNode);
  process.exit(1);
}

// Derive RPA keypairs from the account node
// This creates: m/44'/145'/0'/2/0 (scan) and m/44'/145'/0'/2/1 (spend)
const { scanPubkey, spendPubkey, scanPrivkey, spendPrivkey } = deriveRpaKeys(accountNode);

console.log('=== HD Wallet RPA Setup ===');
console.log('Account path: m/44\'/145\'/0\'');
console.log('Scan key path: m/44\'/145\'/0\'/2/0');
console.log('Spend key path: m/44\'/145\'/0\'/2/1');
console.log();

// Generate a paycode with 8-bit prefix (good default for Fulcrum scanning)
const paycode = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 8 });
const encoded = encodePaycode(paycode);
const prefix = getScanPrefix(paycode);

console.log('Paycode:', encoded);
console.log('Scan prefix:', prefix);
console.log();
console.log('Share this paycode publicly. Anyone can derive fresh');
console.log('one-time addresses from it. Only you can detect and');
console.log('spend the resulting payments.');
