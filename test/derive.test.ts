import { describe, it, expect } from 'vitest';
import { secp256k1, binToHex } from '@bitauth/libauth';
import { derivePaymentAddress, deriveSpendingKey } from '../src/derive.js';
import { computeSharedSecret } from '../src/secret.js';
import {
  scanPubkey, spendPrivkey, spendPubkey,
  senderPrivkey, outpointTxid, outpointIndex,
} from './fixtures.js';

describe('derivePaymentAddress', () => {
  it('derives a valid CashAddr address', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const result = derivePaymentAddress(spendPubkey, sharedSecret);
    expect(result.address).toMatch(/^bitcoincash:q/);
    expect(result.pubkey.length).toBe(33);
    expect(result.childIndex).toBe(0);
    expect(result.sharedSecret).toBe(sharedSecret);
  });

  it('derives different addresses for different child indices', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const addr0 = derivePaymentAddress(spendPubkey, sharedSecret, 0);
    const addr1 = derivePaymentAddress(spendPubkey, sharedSecret, 1);
    const addr2 = derivePaymentAddress(spendPubkey, sharedSecret, 2);
    expect(addr0.address).not.toBe(addr1.address);
    expect(addr1.address).not.toBe(addr2.address);
    expect(addr0.childIndex).toBe(0);
    expect(addr1.childIndex).toBe(1);
  });

  it('derives different addresses for different shared secrets', () => {
    const secret1 = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, 0);
    const secret2 = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, 1);
    const addr1 = derivePaymentAddress(spendPubkey, secret1);
    const addr2 = derivePaymentAddress(spendPubkey, secret2);
    expect(addr1.address).not.toBe(addr2.address);
  });

  it('derives a bchtest: address when testnet=true', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const result = derivePaymentAddress(spendPubkey, sharedSecret, 0, true);
    expect(result.address).toMatch(/^bchtest:q/);
  });

  it('derives a bitcoincash: address when testnet=false (default)', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const result = derivePaymentAddress(spendPubkey, sharedSecret, 0, false);
    expect(result.address).toMatch(/^bitcoincash:q/);
  });
});

describe('deriveSpendingKey', () => {
  it('produces a 32-byte private key', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const key = deriveSpendingKey(spendPrivkey, sharedSecret);
    expect(key.length).toBe(32);
  });

  it('spending key matches the payment address pubkey', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const paymentAddr = derivePaymentAddress(spendPubkey, sharedSecret, 0);
    const spendingKey = deriveSpendingKey(spendPrivkey, sharedSecret, 0);

    // Derive pubkey from spending key
    const derivedPubkey = secp256k1.derivePublicKeyCompressed(spendingKey) as Uint8Array;
    expect(binToHex(derivedPubkey)).toBe(binToHex(paymentAddr.pubkey));
  });

  it('spending key matches for multiple child indices', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    for (const idx of [0, 1, 2, 5]) {
      const paymentAddr = derivePaymentAddress(spendPubkey, sharedSecret, idx);
      const spendingKey = deriveSpendingKey(spendPrivkey, sharedSecret, idx);
      const derivedPubkey = secp256k1.derivePublicKeyCompressed(spendingKey) as Uint8Array;
      expect(binToHex(derivedPubkey)).toBe(binToHex(paymentAddr.pubkey));
    }
  });
});
