/**
 * Shared test keys and constants used across all test files.
 * Key values chosen to match Electron Cash interop test vectors.
 */
import { secp256k1, hexToBin } from '@bitauth/libauth';

// Receiver scan key (privkey = 7)
export const scanPrivkey = hexToBin('0000000000000000000000000000000000000000000000000000000000000007');
export const scanPubkey = secp256k1.derivePublicKeyCompressed(scanPrivkey) as Uint8Array;

// Receiver spend key (privkey = 13)
export const spendPrivkey = hexToBin('000000000000000000000000000000000000000000000000000000000000000d');
export const spendPubkey = secp256k1.derivePublicKeyCompressed(spendPrivkey) as Uint8Array;

// Sender input key (privkey = 37)
export const senderPrivkey = hexToBin('0000000000000000000000000000000000000000000000000000000000000025');
export const senderPubkey = secp256k1.derivePublicKeyCompressed(senderPrivkey) as Uint8Array;

// Standard test outpoint
export const outpointTxid = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
export const outpointIndex = 0;
