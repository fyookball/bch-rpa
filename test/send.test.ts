import { describe, it, expect } from 'vitest';
import { prepareSend, selectDesignatedInput } from '../src/send.js';
import { generatePaycode } from '../src/paycode.js';
import {
  scanPubkey, spendPubkey,
  senderPrivkey, outpointTxid,
} from './fixtures.js';

describe('prepareSend', () => {
  it('derives a single payment address by default', () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey);
    const addresses = prepareSend(paycode, {
      privkey: senderPrivkey,
      outpointTxid,
      outpointIndex: 0,
    });
    expect(addresses.length).toBe(1);
    expect(addresses[0].address).toMatch(/^bitcoincash:q/);
    expect(addresses[0].childIndex).toBe(0);
    expect(addresses[0].pubkey.length).toBe(33);
    expect(addresses[0].sharedSecret.length).toBe(32);
  });

  it('derives multiple payment addresses', () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey);
    const addresses = prepareSend(paycode, {
      privkey: senderPrivkey,
      outpointTxid,
      outpointIndex: 0,
    }, 3);
    expect(addresses.length).toBe(3);
    expect(addresses[0].childIndex).toBe(0);
    expect(addresses[1].childIndex).toBe(1);
    expect(addresses[2].childIndex).toBe(2);
    // All different addresses
    const uniqueAddresses = new Set(addresses.map(a => a.address));
    expect(uniqueAddresses.size).toBe(3);
    // All share the same shared secret
    expect(addresses[0].sharedSecret).toBe(addresses[1].sharedSecret);
  });

  it('produces deterministic results for same inputs', () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey);
    const input = {
      privkey: senderPrivkey,
      outpointTxid,
      outpointIndex: 0,
    };
    const a1 = prepareSend(paycode, input);
    const a2 = prepareSend(paycode, input);
    expect(a1[0].address).toBe(a2[0].address);
  });

  it('different outpoints produce different addresses', () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey);
    const addr0 = prepareSend(paycode, {
      privkey: senderPrivkey,
      outpointTxid,
      outpointIndex: 0,
    });
    const addr1 = prepareSend(paycode, {
      privkey: senderPrivkey,
      outpointTxid,
      outpointIndex: 1,
    });
    expect(addr0[0].address).not.toBe(addr1[0].address);
  });

  it('derives bchtest: address for testnet paycode (version 5)', () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey, { testnet: true });
    const addresses = prepareSend(paycode, {
      privkey: senderPrivkey,
      outpointTxid,
      outpointIndex: 0,
    });
    expect(addresses[0].address).toMatch(/^bchtest:q/);
  });

  it('throws on expired paycode by default', () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey, {
      expiry: Math.floor(Date.now() / 1000) - 3600, // 1 hour ago
    });
    expect(() => prepareSend(paycode, {
      privkey: senderPrivkey,
      outpointTxid,
      outpointIndex: 0,
    })).toThrow('Paycode has expired');
  });

  it('ignoreExpiry bypasses expiry check', () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey, {
      expiry: Math.floor(Date.now() / 1000) - 3600,
    });
    const addresses = prepareSend(paycode, {
      privkey: senderPrivkey,
      outpointTxid,
      outpointIndex: 0,
    }, 1, { ignoreExpiry: true });
    expect(addresses.length).toBe(1);
    expect(addresses[0].address).toMatch(/^bitcoincash:q/);
  });
});

describe('selectDesignatedInput', () => {
  it('returns a value in [0, inputCount) for small counts', () => {
    for (let i = 0; i < 100; i++) {
      const idx = selectDesignatedInput(5);
      expect(idx).toBeGreaterThanOrEqual(0);
      expect(idx).toBeLessThan(5);
    }
  });

  it('caps at 30 for large input counts', () => {
    for (let i = 0; i < 100; i++) {
      const idx = selectDesignatedInput(100);
      expect(idx).toBeGreaterThanOrEqual(0);
      expect(idx).toBeLessThan(30);
    }
  });

  it('returns 0 for inputCount 1', () => {
    // Only one valid index (0), so must always return 0
    for (let i = 0; i < 10; i++) {
      expect(selectDesignatedInput(1)).toBe(0);
    }
  });
});
