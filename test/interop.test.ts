/**
 * Interop test vectors generated from the Electron Cash reference implementation.
 * Source: github.com/Electron-Cash/Electron-Cash/blob/master/electroncash/rpa/paycode.py
 *
 * These vectors were produced by running the _calculate_paycode_shared_secret
 * algorithm with pure Python secp256k1 arithmetic, matching the exact steps:
 * 1. ECDH point multiply
 * 2-3. x-coord to 33 bytes big-endian
 * 4-5. SHA256 → BigInt
 * 6-7. SHA256(outpoint_string as UTF-8) → BigInt
 * 8-9. Arbitrary-precision add → dynamic-length bytes
 * 10. SHA256 → 32-byte shared secret
 */
import { describe, it, expect } from 'vitest';
import { secp256k1, binToHex, sha256, binToBigIntUintBE, bigIntToBinUintBE, utf8ToBin } from '@bitauth/libauth';
import * as noble from '@noble/secp256k1';
import { computeSharedSecret } from '../src/secret.js';
import { derivePaymentAddress, deriveSpendingKey } from '../src/derive.js';
import { prepareSend } from '../src/send.js';
import { generatePaycode } from '../src/paycode.js';
import { tryTransaction } from '../src/scan.js';
import {
  scanPrivkey as privA,
  scanPubkey as pubA,
  spendPrivkey as privB,
  spendPubkey as pubB,
  senderPrivkey as privSender,
  senderPubkey as pubSender,
  outpointTxid,
} from './fixtures.js';

describe('interop: Electron Cash reference vectors', () => {
  it('pubkey derivation matches reference', () => {
    expect(binToHex(pubA)).toBe('025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc');
    expect(binToHex(pubB)).toBe('03f28773c2d975288bc7d1d205c3748651b075fbc6610e58cddeeddf8f19405aa8');
    expect(binToHex(pubSender)).toBe('0362d14dab4150bf497402fdc45a215e10dcb01c354959b10cfe31c7e9d87ff33d');
  });

  it('shared secret (privA=7 * pubB=13G, outpoint idx 0) matches reference', () => {
    // This vector exercises the basic ECDH path
    const secret = computeSharedSecret(privA, pubB, outpointTxid, 0);
    expect(binToHex(secret)).toBe('ec38e0aca40c240ef0eb506765e780ec78279c630e124186f828144e0875ad26');
  });

  it('shared secret (privSender=37 * pubA=7G, outpoint idx 0) matches reference — 257-bit grand sum', () => {
    // This vector has a 257-bit grand_sum, testing the overflow path
    const secret = computeSharedSecret(privSender, pubA, outpointTxid, 0);
    expect(binToHex(secret)).toBe('e4597ed066ca88ad4abb72f290251acaa5b680e574dad641b6bc4e38fbfa34b1');
  });

  it('ECDH symmetry matches reference: sender and receiver derive identical secret', () => {
    // Sender: privSender(37) * scanPubkey(7*G)
    const senderSecret = computeSharedSecret(privSender, pubA, outpointTxid, 0);
    // Receiver: scanPrivkey(7) * senderPubkey(37*G)
    const receiverSecret = computeSharedSecret(privA, pubSender, outpointTxid, 0);

    expect(binToHex(senderSecret)).toBe(binToHex(receiverSecret));
    expect(binToHex(senderSecret)).toBe('e4597ed066ca88ad4abb72f290251acaa5b680e574dad641b6bc4e38fbfa34b1');
  });

  it('full roundtrip: prepareSend → tryTransaction → deriveSpendingKey', () => {
    // Receiver generates paycode with scanPubkey=7*G, spendPubkey=13*G
    const paycode = generatePaycode(pubA, pubB);

    // Sender derives payment address
    const addresses = prepareSend(paycode, {
      privkey: privSender,
      outpointTxid,
      outpointIndex: 0,
    });
    expect(addresses.length).toBe(1);

    // Build synthetic transaction with the payment
    const tx = {
      txid: '0000000000000000000000000000000000000000000000000000000000000001',
      inputs: [{
        pubkey: pubSender,
        serializedInput: new Uint8Array(0),
        outpointTxid,
        outpointIndex: 0,
      }],
      outputs: [
        { address: addresses[0].address, value: 100000n },
      ],
    };

    // Receiver scans: scanPrivkey=7, spendPubkey=13*G
    const matches = tryTransaction(tx, privA, pubB);
    expect(matches.length).toBe(1);
    expect(matches[0].outputIndices).toEqual([0]);

    // Verify shared secrets match
    expect(binToHex(matches[0].sharedSecret)).toBe(binToHex(addresses[0].sharedSecret));

    // Receiver derives spending key: spendPrivkey=13
    const spendingKey = deriveSpendingKey(privB, matches[0].sharedSecret, 0);
    const spendingPubkey = secp256k1.derivePublicKeyCompressed(spendingKey) as Uint8Array;

    // Spending pubkey must match the payment address pubkey
    expect(binToHex(spendingPubkey)).toBe(binToHex(addresses[0].pubkey));
  });
});

describe('cross-library ECDH regression: noble vs libauth', () => {
  it('noble getSharedSecret produces the same ECDH x-coordinate as libauth mulTweak', () => {
    // Compute ECDH with noble: privSender(37) * pubA(7*G)
    // noble.getSharedSecret returns the full compressed point (33 bytes)
    const nobleShared = noble.getSharedSecret(privSender, pubA, true);
    // Extract x-coordinate (bytes 1..33)
    const nobleX = nobleShared.slice(1);

    // Compute ECDH with libauth's mulTweakPublicKeyCompressed
    const libauthResult = secp256k1.mulTweakPublicKeyCompressed(pubA, privSender);
    expect(typeof libauthResult).not.toBe('string');
    const libauthX = (libauthResult as Uint8Array).slice(1);

    // The x-coordinates must match — this confirms libauth's tweak function
    // produces identical ECDH output to noble's dedicated getSharedSecret
    expect(binToHex(libauthX)).toBe(binToHex(nobleX));
  });

  it('noble-based full shared secret matches computeSharedSecret', () => {
    // Reimplement the full 10-step RPA shared secret algorithm using noble
    // to verify computeSharedSecret independently

    // Step 1: ECDH via noble
    const nobleShared = noble.getSharedSecret(privSender, pubA, true);
    const xCoord = nobleShared.slice(1); // 32 bytes

    // Steps 2-3: Left-pad x-coord to 33 bytes
    const ecdhXBytes33 = new Uint8Array(33);
    ecdhXBytes33.set(xCoord, 1);

    // Step 4-5: SHA256 → BigInt
    const shaEcdh = sha256.hash(ecdhXBytes33);
    const shaEcdhInt = binToBigIntUintBE(shaEcdh);

    // Step 6-7: SHA256(outpoint string) → BigInt
    const outpointString = outpointTxid.toLowerCase() + '0';
    const outpointHash = sha256.hash(utf8ToBin(outpointString));
    const outpointInt = binToBigIntUintBE(outpointHash);

    // Step 8-9: Add
    const grandSum = shaEcdhInt + outpointInt;
    const grandBytes = bigIntToBinUintBE(grandSum);

    // Step 10: SHA256
    const nobleSecret = sha256.hash(grandBytes);

    // Compare against computeSharedSecret
    const libauthSecret = computeSharedSecret(privSender, pubA, outpointTxid, 0);
    expect(binToHex(nobleSecret)).toBe(binToHex(libauthSecret));

    // Also verify against the known Electron Cash vector
    expect(binToHex(nobleSecret)).toBe('e4597ed066ca88ad4abb72f290251acaa5b680e574dad641b6bc4e38fbfa34b1');
  });
});
