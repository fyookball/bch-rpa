import { describe, it, expect } from 'vitest';
import { deriveHdPrivateNodeFromSeed, deriveHdPrivateNodeChild, hexToBin, binToHex } from '@bitauth/libauth';
import { deriveRpaKeys } from '../src/hd.js';

const HARDENED = 0x80000000;

/** Derive a BIP44 BCH account node: m/44'/145'/accountIndex' */
function deriveAccountNode(seed: Uint8Array, accountIndex: number = 0) {
  const root = deriveHdPrivateNodeFromSeed(seed);
  const purpose = deriveHdPrivateNodeChild(root, 44 + HARDENED);
  const coinType = deriveHdPrivateNodeChild(purpose, 145 + HARDENED);
  return deriveHdPrivateNodeChild(coinType, accountIndex + HARDENED);
}

// Deterministic 16-byte seed for testing
const testSeed = hexToBin('000102030405060708090a0b0c0d0e0f');

describe('deriveRpaKeys', () => {
  it('derives deterministic scan and spend keys from known seed', () => {
    const accountNode = deriveAccountNode(testSeed);
    const keys = deriveRpaKeys(accountNode);

    // Keys should be deterministic — same seed always produces same keys
    const keys2 = deriveRpaKeys(accountNode);
    expect(binToHex(keys.scanPrivkey)).toBe(binToHex(keys2.scanPrivkey));
    expect(binToHex(keys.spendPrivkey)).toBe(binToHex(keys2.spendPrivkey));
  });

  it('produces valid compressed pubkeys (02/03 prefix, 33 bytes)', () => {
    const accountNode = deriveAccountNode(testSeed);
    const keys = deriveRpaKeys(accountNode);

    expect(keys.scanPubkey.length).toBe(33);
    expect(keys.spendPubkey.length).toBe(33);
    expect([0x02, 0x03]).toContain(keys.scanPubkey[0]);
    expect([0x02, 0x03]).toContain(keys.spendPubkey[0]);
  });

  it('produces 32-byte private keys', () => {
    const accountNode = deriveAccountNode(testSeed);
    const keys = deriveRpaKeys(accountNode);

    expect(keys.scanPrivkey.length).toBe(32);
    expect(keys.spendPrivkey.length).toBe(32);
  });

  it('scan and spend keys are different from each other', () => {
    const accountNode = deriveAccountNode(testSeed);
    const keys = deriveRpaKeys(accountNode);

    expect(binToHex(keys.scanPrivkey)).not.toBe(binToHex(keys.spendPrivkey));
    expect(binToHex(keys.scanPubkey)).not.toBe(binToHex(keys.spendPubkey));
  });

  it('different account nodes produce different keys', () => {
    const account0 = deriveAccountNode(testSeed, 0);
    const account1 = deriveAccountNode(testSeed, 1);

    const keys0 = deriveRpaKeys(account0);
    const keys1 = deriveRpaKeys(account1);

    expect(binToHex(keys0.scanPrivkey)).not.toBe(binToHex(keys1.scanPrivkey));
    expect(binToHex(keys0.spendPrivkey)).not.toBe(binToHex(keys1.spendPrivkey));
  });

  it('custom indices produce different keys than defaults', () => {
    const accountNode = deriveAccountNode(testSeed);
    const defaultKeys = deriveRpaKeys(accountNode);
    const customKeys = deriveRpaKeys(accountNode, {
      chainIndex: 3,
      scanIndex: 0,
      spendIndex: 1,
    });

    // Different chain index → different keys
    expect(binToHex(defaultKeys.scanPrivkey)).not.toBe(binToHex(customKeys.scanPrivkey));
    expect(binToHex(defaultKeys.spendPrivkey)).not.toBe(binToHex(customKeys.spendPrivkey));

    // Custom keys are still valid
    expect(customKeys.scanPubkey.length).toBe(33);
    expect(customKeys.spendPubkey.length).toBe(33);
  });

  it('explicit defaults match implicit defaults', () => {
    const accountNode = deriveAccountNode(testSeed);
    const implicit = deriveRpaKeys(accountNode);
    const explicit = deriveRpaKeys(accountNode, {
      chainIndex: 2,
      scanIndex: 0,
      spendIndex: 1,
    });

    expect(binToHex(implicit.scanPrivkey)).toBe(binToHex(explicit.scanPrivkey));
    expect(binToHex(implicit.spendPrivkey)).toBe(binToHex(explicit.spendPrivkey));
  });
});
