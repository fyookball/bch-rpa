import { describe, it, expect } from 'vitest';
import {
  secp256k1,
  sha256,
  hexToBin,
  binToHex,
  binToBigIntUintBE,
  bigIntToBinUintBE,
  utf8ToBin,
} from '@bitauth/libauth';
import { computeSharedSecret } from '../src/secret.js';
import {
  scanPrivkey as privA,
  scanPubkey as pubA,
  spendPrivkey as privB,
  spendPubkey as pubB,
  outpointTxid as testOutpointTxid,
  outpointIndex as testOutpointIndex,
} from './fixtures.js';

describe('computeSharedSecret', () => {
  it('produces a 32-byte result', () => {
    const secret = computeSharedSecret(privA, pubB, testOutpointTxid, testOutpointIndex);
    expect(secret.length).toBe(32);
  });

  it('is symmetric: sender and receiver derive the same secret', () => {
    // Sender uses their privkey + receiver scan pubkey
    const senderSecret = computeSharedSecret(privA, pubB, testOutpointTxid, testOutpointIndex);
    // Receiver uses their scan privkey + sender input pubkey
    const receiverSecret = computeSharedSecret(privB, pubA, testOutpointTxid, testOutpointIndex);
    expect(binToHex(senderSecret)).toBe(binToHex(receiverSecret));
  });

  it('different outpoints produce different secrets', () => {
    const secret0 = computeSharedSecret(privA, pubB, testOutpointTxid, 0);
    const secret1 = computeSharedSecret(privA, pubB, testOutpointTxid, 1);
    expect(binToHex(secret0)).not.toBe(binToHex(secret1));
  });

  it('different keys produce different secrets', () => {
    const privC = hexToBin('0000000000000000000000000000000000000000000000000000000000000013');
    const pubC = secp256k1.derivePublicKeyCompressed(privC) as Uint8Array;
    const secretAB = computeSharedSecret(privA, pubB, testOutpointTxid, 0);
    const secretAC = computeSharedSecret(privA, pubC, testOutpointTxid, 0);
    expect(binToHex(secretAB)).not.toBe(binToHex(secretAC));
  });

  it('verifies intermediate steps against manual computation', () => {
    // Step 1: ECDH
    const ecdhResult = secp256k1.mulTweakPublicKeyCompressed(pubB, privA) as Uint8Array;
    const xCoord = ecdhResult.slice(1);

    // Steps 2-3: 33 bytes, left-padded
    const ecdhXBytes33 = new Uint8Array(33);
    ecdhXBytes33.set(xCoord, 1);

    // Step 4: SHA256 of ecdh x
    const shaEcdh = sha256.hash(ecdhXBytes33);
    const shaEcdhInt = binToBigIntUintBE(shaEcdh);

    // Step 6-7: Outpoint hash
    const outStr = testOutpointTxid + '0';
    const outHash = sha256.hash(utf8ToBin(outStr));
    const outInt = binToBigIntUintBE(outHash);

    // Step 8-10
    const grandSum = shaEcdhInt + outInt;
    const grandBytes = bigIntToBinUintBE(grandSum);
    const expected = sha256.hash(grandBytes);

    const actual = computeSharedSecret(privA, pubB, testOutpointTxid, 0);
    expect(binToHex(actual)).toBe(binToHex(expected));
  });

  it('handles 257-bit grand sum edge case', () => {
    // Create a scenario where both SHA256 outputs have high leading bits
    // so their sum exceeds 256 bits. We can't easily force this with
    // specific keys, but we verify the code handles arbitrary-length bigints.
    // Use high-valued keys that are more likely to produce large sums.
    const highPriv = hexToBin('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140');
    // This is the secp256k1 order minus 1, which is a valid private key
    const highPub = secp256k1.derivePublicKeyCompressed(highPriv) as Uint8Array;

    // This should not throw
    const secret = computeSharedSecret(privA, highPub, testOutpointTxid, 0);
    expect(secret.length).toBe(32);
  });

  it('throws on invalid pubkey', () => {
    const badPub = new Uint8Array(33);
    expect(() => computeSharedSecret(privA, badPub, testOutpointTxid, 0)).toThrow('Invalid public key');
  });

  it('throws on invalid private key (zero)', () => {
    const zeroPk = new Uint8Array(32);
    expect(() => computeSharedSecret(zeroPk, pubB, testOutpointTxid, 0)).toThrow('Invalid private key');
  });

  it('normalizes mixed-case outpointTxid to lowercase', () => {
    const lower = testOutpointTxid.toLowerCase();
    const upper = testOutpointTxid.toUpperCase();
    const mixed = testOutpointTxid.slice(0, 32).toUpperCase() + testOutpointTxid.slice(32).toLowerCase();

    const secretLower = computeSharedSecret(privA, pubB, lower, 0);
    const secretUpper = computeSharedSecret(privA, pubB, upper, 0);
    const secretMixed = computeSharedSecret(privA, pubB, mixed, 0);

    expect(binToHex(secretLower)).toBe(binToHex(secretUpper));
    expect(binToHex(secretLower)).toBe(binToHex(secretMixed));
  });

  it('throws on invalid outpointTxid', () => {
    expect(() => computeSharedSecret(privA, pubB, 'short', 0)).toThrow('Invalid outpointTxid');
  });

  it('throws on non-hex outpointTxid', () => {
    const nonHex = 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz';
    expect(() => computeSharedSecret(privA, pubB, nonHex, 0)).toThrow('Invalid outpointTxid');
  });

  it('throws on negative outpointIndex', () => {
    expect(() => computeSharedSecret(privA, pubB, testOutpointTxid, -1)).toThrow('Invalid outpointIndex');
  });

  it('throws on non-integer outpointIndex', () => {
    expect(() => computeSharedSecret(privA, pubB, testOutpointTxid, 1.5)).toThrow('Invalid outpointIndex');
  });
});
