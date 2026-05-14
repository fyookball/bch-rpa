import {
  deriveHdPublicNodeChild,
  deriveHdPrivateNodeChild,
  secp256k1,
  sha256,
  ripemd160,
  encodeCashAddress,
  CashAddressType,
  validateSecp256k1PrivateKey,
} from '@bitauth/libauth';
import type { HdPublicNodeValid, HdPrivateNodeValid } from '@bitauth/libauth';
import type { RpaPaymentAddress } from './types.js';

function hash160(data: Uint8Array): Uint8Array {
  return ripemd160.hash(sha256.hash(data));
}

/**
 * Derive a one-time payment address from the receiver's spend pubkey and a shared secret.
 * Uses BIP32 CKDpub with a synthetic HD node.
 */
export function derivePaymentAddress(
  spendPubkey: Uint8Array,
  sharedSecret: Uint8Array,
  childIndex: number = 0,
  testnet: boolean = false,
): RpaPaymentAddress {
  if (!secp256k1.validatePublicKey(spendPubkey)) {
    throw new Error('Invalid spendPubkey: must be a 33-byte compressed secp256k1 point');
  }
  if (sharedSecret.length !== 32) {
    throw new Error('Invalid sharedSecret: must be 32 bytes');
  }
  if (!Number.isInteger(childIndex) || childIndex < 0 || childIndex >= 0x80000000) {
    throw new Error('Invalid childIndex: must be an integer in [0, 2^31)');
  }

  const parentNode: HdPublicNodeValid = {
    publicKey: spendPubkey,
    chainCode: sharedSecret,
    childIndex: 0,
    depth: 0,
    parentFingerprint: new Uint8Array(4),
  };

  const childNode = deriveHdPublicNodeChild(parentNode, childIndex);
  if (typeof childNode === 'string') {
    throw new Error(`HD public derivation failed: ${childNode}`);
  }

  const pubkeyHash = hash160(childNode.publicKey);
  const { address } = encodeCashAddress({
    payload: pubkeyHash,
    type: CashAddressType.p2pkh,
    prefix: testnet ? 'bchtest' : 'bitcoincash',
  });

  return {
    address,
    pubkey: childNode.publicKey,
    childIndex,
    sharedSecret,
  };
}

/**
 * Derive the spending private key for a one-time address.
 * Uses BIP32 CKDpriv with a synthetic HD node.
 */
export function deriveSpendingKey(
  spendPrivkey: Uint8Array,
  sharedSecret: Uint8Array,
  childIndex: number = 0,
): Uint8Array {
  if (!validateSecp256k1PrivateKey(spendPrivkey)) {
    throw new Error('Invalid spendPrivkey: must be a 32-byte valid secp256k1 scalar');
  }
  if (sharedSecret.length !== 32) {
    throw new Error('Invalid sharedSecret: must be 32 bytes');
  }
  if (!Number.isInteger(childIndex) || childIndex < 0 || childIndex >= 0x80000000) {
    throw new Error('Invalid childIndex: must be an integer in [0, 2^31)');
  }

  const parentNode: HdPrivateNodeValid = {
    privateKey: spendPrivkey,
    chainCode: sharedSecret,
    childIndex: 0,
    depth: 0,
    parentFingerprint: new Uint8Array(4),
  };

  const childNode = deriveHdPrivateNodeChild(parentNode, childIndex);
  if (typeof childNode === 'string') {
    throw new Error(`HD private derivation failed: ${childNode}`);
  }

  return childNode.privateKey;
}
