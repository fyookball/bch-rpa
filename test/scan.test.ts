import { describe, it, expect } from 'vitest';
import { secp256k1, hexToBin, binToHex, sha256 } from '@bitauth/libauth';
import { tryTransaction, tryTransactions, scanTransaction, matchesPrefix } from '../src/scan.js';
import { computeSharedSecret } from '../src/secret.js';
import { derivePaymentAddress, deriveSpendingKey } from '../src/derive.js';
import type { RpaScanTransaction } from '../src/types.js';
import {
  scanPrivkey, scanPubkey, spendPrivkey, spendPubkey,
  senderPrivkey, senderPubkey, outpointTxid, outpointIndex,
} from './fixtures.js';

/**
 * Build a synthetic transaction that represents a payment to a paycode.
 */
function buildRpaTransaction(): RpaScanTransaction {
  // Sender computes shared secret and derives payment address
  const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
  const payment = derivePaymentAddress(spendPubkey, sharedSecret, 0);

  return {
    txid: 'deadbeef00000000000000000000000000000000000000000000000000000001',
    inputs: [{
      pubkey: senderPubkey,
      serializedInput: new Uint8Array(0),
      outpointTxid,
      outpointIndex,
    }],
    outputs: [
      { address: payment.address, value: 100000n },
      { address: 'bitcoincash:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0a0u9dqx', value: 50000n }, // change
    ],
  };
}

describe('tryTransaction', () => {
  it('finds an RPA match in a synthetic transaction', () => {
    const tx = buildRpaTransaction();
    const matches = tryTransaction(tx, scanPrivkey, spendPubkey);

    expect(matches.length).toBe(1);
    expect(matches[0].inputIndex).toBe(0);
    expect(matches[0].outputIndices).toEqual([0]);
    expect(matches[0].addresses.length).toBe(1);
    expect(matches[0].sharedSecret.length).toBe(32);
  });

  it('returns empty array when no match', () => {
    const tx: RpaScanTransaction = {
      txid: 'deadbeef00000000000000000000000000000000000000000000000000000002',
      inputs: [{
        pubkey: senderPubkey,
        serializedInput: new Uint8Array(0),
        outpointTxid,
        outpointIndex,
      }],
      outputs: [
        { address: 'bitcoincash:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0a0u9dqx', value: 100000n },
      ],
    };
    const matches = tryTransaction(tx, scanPrivkey, spendPubkey);
    expect(matches.length).toBe(0);
  });

  it('skips inputs without pubkey', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const payment = derivePaymentAddress(spendPubkey, sharedSecret, 0);

    const tx: RpaScanTransaction = {
      txid: 'deadbeef00000000000000000000000000000000000000000000000000000003',
      inputs: [
        { pubkey: null, serializedInput: new Uint8Array(0), outpointTxid, outpointIndex },
        { pubkey: senderPubkey, serializedInput: new Uint8Array(0), outpointTxid, outpointIndex },
      ],
      outputs: [
        { address: payment.address, value: 100000n },
      ],
    };
    const matches = tryTransaction(tx, scanPrivkey, spendPubkey);
    expect(matches.length).toBe(1);
    expect(matches[0].inputIndex).toBe(1); // skipped input 0
  });

  it('finds multiple outputs to same paycode', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const payment0 = derivePaymentAddress(spendPubkey, sharedSecret, 0);
    const payment1 = derivePaymentAddress(spendPubkey, sharedSecret, 1);

    const tx: RpaScanTransaction = {
      txid: 'deadbeef00000000000000000000000000000000000000000000000000000004',
      inputs: [{
        pubkey: senderPubkey,
        serializedInput: new Uint8Array(0),
        outpointTxid,
        outpointIndex,
      }],
      outputs: [
        { address: payment0.address, value: 50000n },
        { address: payment1.address, value: 50000n },
      ],
    };
    const matches = tryTransaction(tx, scanPrivkey, spendPubkey);
    expect(matches.length).toBe(1);
    expect(matches[0].outputIndices.length).toBe(2);
    expect(matches[0].outputIndices).toEqual([0, 1]);
  });

  it('full roundtrip: send → scan → derive spending key', () => {
    const tx = buildRpaTransaction();
    const matches = tryTransaction(tx, scanPrivkey, spendPubkey);
    expect(matches.length).toBe(1);

    // Derive spending key using match info
    const spendingKey = deriveSpendingKey(spendPrivkey, matches[0].sharedSecret, 0);
    const derivedPubkey = secp256k1.derivePublicKeyCompressed(spendingKey) as Uint8Array;

    // Verify: the pubkey from spending key matches the payment address
    const paymentAddr = derivePaymentAddress(spendPubkey, matches[0].sharedSecret, 0);
    expect(binToHex(derivedPubkey)).toBe(binToHex(paymentAddr.pubkey));
  });

  it('finds a testnet RPA match when testnet=true', () => {
    // Build a testnet transaction
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const payment = derivePaymentAddress(spendPubkey, sharedSecret, 0, true);
    expect(payment.address).toMatch(/^bchtest:q/);

    const tx: RpaScanTransaction = {
      txid: 'deadbeef00000000000000000000000000000000000000000000000000000099',
      inputs: [{
        pubkey: senderPubkey,
        serializedInput: new Uint8Array(0),
        outpointTxid,
        outpointIndex,
      }],
      outputs: [
        { address: payment.address, value: 100000n },
      ],
    };

    // Must pass testnet=true to match bchtest: addresses
    const matches = tryTransaction(tx, scanPrivkey, spendPubkey, true);
    expect(matches.length).toBe(1);
    expect(matches[0].addresses[0]).toMatch(/^bchtest:q/);

    // Without testnet flag, addresses won't match (different prefix)
    const noMatch = tryTransaction(tx, scanPrivkey, spendPubkey, false);
    expect(noMatch.length).toBe(0);
  });
});

describe('tryTransactions', () => {
  it('processes multiple transactions and returns map', () => {
    const tx1 = buildRpaTransaction();
    const tx2: RpaScanTransaction = {
      txid: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      inputs: [{
        pubkey: senderPubkey,
        serializedInput: new Uint8Array(0),
        outpointTxid,
        outpointIndex: 99, // different outpoint → different secret → no match
      }],
      outputs: [
        { address: 'bitcoincash:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0a0u9dqx', value: 100000n },
      ],
    };

    const results = tryTransactions([tx1, tx2], scanPrivkey, spendPubkey);
    expect(results.size).toBe(1);
    expect(results.has(tx1.txid)).toBe(true);
  });
});

describe('matchesPrefix', () => {
  it('returns true for prefixSize 0', () => {
    expect(matchesPrefix(new Uint8Array(0), scanPubkey, 0)).toBe(true);
  });

  it('returns false for empty serialized input with non-zero prefix', () => {
    expect(matchesPrefix(new Uint8Array(0), scanPubkey, 8)).toBe(false);
  });
});

describe('scanTransaction', () => {
  it('works like tryTransaction when prefixSize is 0', () => {
    const tx = buildRpaTransaction();
    const matches = scanTransaction(tx, scanPrivkey, spendPubkey, 0, scanPubkey);
    expect(matches.length).toBe(1);
    expect(matches[0].outputIndices).toEqual([0]);
  });

  it('finds match when serializedInput prefix matches scanPubkey', () => {
    // Build a serialized input whose double-SHA256 prefix matches scanPubkey
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const payment = derivePaymentAddress(spendPubkey, sharedSecret, 0);

    // We need to find/craft a serializedInput whose double-SHA256 hex starts with
    // the same chars as scanPubkey hex (skipping 02/03 prefix byte).
    // The scanPubkey hex after the prefix byte:
    const scanHex = binToHex(scanPubkey);
    const targetPrefix = scanHex.slice(2, 3); // 1 hex char for prefixSize=4

    // Brute-force a short nonce to find a matching serialized input
    let serializedInput: Uint8Array | null = null;
    for (let nonce = 0; nonce < 100000; nonce++) {
      const candidate = new Uint8Array(36); // outpointHash(32) + outpointIndex(4)
      candidate.set(hexToBin(outpointTxid.slice(0, 64)));
      candidate[32] = (nonce >> 24) & 0xff;
      candidate[33] = (nonce >> 16) & 0xff;
      candidate[34] = (nonce >> 8) & 0xff;
      candidate[35] = nonce & 0xff;
      const hash = sha256.hash(sha256.hash(candidate));
      if (binToHex(hash).slice(0, 1) === targetPrefix) {
        serializedInput = candidate;
        break;
      }
    }
    expect(serializedInput).not.toBeNull();

    const tx: RpaScanTransaction = {
      txid: 'deadbeef00000000000000000000000000000000000000000000000000000010',
      inputs: [{
        pubkey: senderPubkey,
        serializedInput: serializedInput!,
        outpointTxid,
        outpointIndex,
      }],
      outputs: [
        { address: payment.address, value: 100000n },
      ],
    };

    const matches = scanTransaction(tx, scanPrivkey, spendPubkey, 4, scanPubkey);
    expect(matches.length).toBe(1);
    expect(matches[0].outputIndices).toEqual([0]);
  });

  it('rejects input when prefix does not match', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const payment = derivePaymentAddress(spendPubkey, sharedSecret, 0);

    // Craft a serialized input whose prefix does NOT match
    const scanHex = binToHex(scanPubkey);
    const targetPrefix = scanHex.slice(2, 3);

    let serializedInput: Uint8Array | null = null;
    for (let nonce = 0; nonce < 100000; nonce++) {
      const candidate = new Uint8Array(36);
      candidate.set(hexToBin(outpointTxid.slice(0, 64)));
      candidate[32] = (nonce >> 24) & 0xff;
      candidate[33] = (nonce >> 16) & 0xff;
      candidate[34] = (nonce >> 8) & 0xff;
      candidate[35] = nonce & 0xff;
      const hash = sha256.hash(sha256.hash(candidate));
      if (binToHex(hash).slice(0, 1) !== targetPrefix) {
        serializedInput = candidate;
        break;
      }
    }
    expect(serializedInput).not.toBeNull();

    const tx: RpaScanTransaction = {
      txid: 'deadbeef00000000000000000000000000000000000000000000000000000011',
      inputs: [{
        pubkey: senderPubkey,
        serializedInput: serializedInput!,
        outpointTxid,
        outpointIndex,
      }],
      outputs: [
        { address: payment.address, value: 100000n },
      ],
    };

    const matches = scanTransaction(tx, scanPrivkey, spendPubkey, 4, scanPubkey);
    expect(matches.length).toBe(0);
  });
});

describe('tryTransaction input cap', () => {
  it('only scans the first 30 inputs, ignoring input 31+', () => {
    // Put the matching input at index 30 (31st input) — should be ignored
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const payment = derivePaymentAddress(spendPubkey, sharedSecret, 0);

    // 30 dummy inputs with null pubkeys, then the real input at index 30
    const dummyInputs = Array.from({ length: 30 }, (_, i) => ({
      pubkey: null as Uint8Array | null,
      serializedInput: new Uint8Array(0),
      outpointTxid: '0000000000000000000000000000000000000000000000000000000000000000',
      outpointIndex: i,
    }));
    const realInput = {
      pubkey: senderPubkey as Uint8Array | null,
      serializedInput: new Uint8Array(0),
      outpointTxid,
      outpointIndex,
    };

    const tx: RpaScanTransaction = {
      txid: 'deadbeef00000000000000000000000000000000000000000000000000000020',
      inputs: [...dummyInputs, realInput], // 31 inputs; real one at index 30
      outputs: [
        { address: payment.address, value: 100000n },
      ],
    };

    // Input at index 30 should be beyond the scan limit
    const matches = tryTransaction(tx, scanPrivkey, spendPubkey);
    expect(matches.length).toBe(0);
  });

  it('scans input at index 29 (last within cap)', () => {
    const sharedSecret = computeSharedSecret(senderPrivkey, scanPubkey, outpointTxid, outpointIndex);
    const payment = derivePaymentAddress(spendPubkey, sharedSecret, 0);

    // 29 dummy inputs, then the real input at index 29
    const dummyInputs = Array.from({ length: 29 }, (_, i) => ({
      pubkey: null as Uint8Array | null,
      serializedInput: new Uint8Array(0),
      outpointTxid: '0000000000000000000000000000000000000000000000000000000000000000',
      outpointIndex: i,
    }));
    const realInput = {
      pubkey: senderPubkey as Uint8Array | null,
      serializedInput: new Uint8Array(0),
      outpointTxid,
      outpointIndex,
    };

    const tx: RpaScanTransaction = {
      txid: 'deadbeef00000000000000000000000000000000000000000000000000000021',
      inputs: [...dummyInputs, realInput], // 30 inputs; real one at index 29
      outputs: [
        { address: payment.address, value: 100000n },
      ],
    };

    const matches = tryTransaction(tx, scanPrivkey, spendPubkey);
    expect(matches.length).toBe(1);
    expect(matches[0].inputIndex).toBe(29);
  });
});
