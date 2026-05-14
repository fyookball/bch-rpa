import { describe, it, expect } from 'vitest';
import {
  generatePaycode,
  encodePaycode,
  decodePaycode,
  validatePaycode,
  getScanPrefix,
  isExpired,
} from '../src/paycode.js';
import { scanPubkey, spendPubkey } from './fixtures.js';

describe('paycode', () => {
  describe('generatePaycode', () => {
    it('creates a mainnet paycode with defaults', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey);
      expect(pc.version).toBe(1);
      expect(pc.prefixSize).toBe(0);
      expect(pc.expiry).toBe(0);
      expect(pc.scanPubkey).toEqual(scanPubkey);
      expect(pc.spendPubkey).toEqual(spendPubkey);
    });

    it('creates a testnet paycode with options', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey, {
        testnet: true,
        prefixSize: 8,
        expiry: 1700000000,
      });
      expect(pc.version).toBe(5);
      expect(pc.prefixSize).toBe(8);
      expect(pc.expiry).toBe(1700000000);
    });
  });

  describe('encode/decode roundtrip', () => {
    it('roundtrips a mainnet paycode', () => {
      const original = generatePaycode(scanPubkey, spendPubkey);
      const encoded = encodePaycode(original);
      expect(encoded.startsWith('paycode:')).toBe(true);

      const decoded = decodePaycode(encoded);
      expect(decoded.version).toBe(original.version);
      expect(decoded.prefixSize).toBe(original.prefixSize);
      expect(decoded.scanPubkey).toEqual(original.scanPubkey);
      expect(decoded.spendPubkey).toEqual(original.spendPubkey);
      expect(decoded.expiry).toBe(original.expiry);
    });

    it('roundtrips a testnet paycode', () => {
      const original = generatePaycode(scanPubkey, spendPubkey, { testnet: true });
      const encoded = encodePaycode(original);
      expect(encoded.startsWith('paycodetest:')).toBe(true);

      const decoded = decodePaycode(encoded);
      expect(decoded.version).toBe(5);
    });

    it('roundtrips with expiry', () => {
      const original = generatePaycode(scanPubkey, spendPubkey, { expiry: 1700000000 });
      const encoded = encodePaycode(original);
      const decoded = decodePaycode(encoded);
      expect(decoded.expiry).toBe(1700000000);
    });

    it('roundtrips with all prefix sizes', () => {
      for (const prefixSize of [0, 4, 8, 12, 16]) {
        const original = generatePaycode(scanPubkey, spendPubkey, { prefixSize });
        const encoded = encodePaycode(original);
        const decoded = decodePaycode(encoded);
        expect(decoded.prefixSize).toBe(prefixSize);
      }
    });
  });

  describe('decodePaycode errors', () => {
    it('throws on invalid cashaddr', () => {
      expect(() => decodePaycode('paycode:invalid')).toThrow();
    });
  });

  describe('validatePaycode', () => {
    it('validates a correct paycode', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey);
      expect(validatePaycode(pc)).toEqual({ valid: true });
    });

    it('rejects invalid version', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey);
      pc.version = 3;
      const result = validatePaycode(pc);
      expect(result.valid).toBe(false);
      expect(result.error).toContain('version');
    });

    it('rejects invalid prefixSize', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey);
      pc.prefixSize = 7;
      const result = validatePaycode(pc);
      expect(result.valid).toBe(false);
      expect(result.error).toContain('prefixSize');
    });

    it('rejects invalid pubkey', () => {
      const badKey = new Uint8Array(33);
      expect(() => generatePaycode(badKey, spendPubkey)).toThrow('scanPubkey');
    });
  });

  describe('isExpired', () => {
    it('returns false when expiry is 0 (no expiry)', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey, { expiry: 0 });
      expect(isExpired(pc)).toBe(false);
    });

    it('returns false when expiry is in the future', () => {
      const futureExpiry = Math.floor(Date.now() / 1000) + 3600;
      const pc = generatePaycode(scanPubkey, spendPubkey, { expiry: futureExpiry });
      expect(isExpired(pc)).toBe(false);
    });

    it('returns true when expiry is in the past', () => {
      const pastExpiry = Math.floor(Date.now() / 1000) - 3600;
      const pc = generatePaycode(scanPubkey, spendPubkey, { expiry: pastExpiry });
      expect(isExpired(pc)).toBe(true);
    });

    it('accepts custom now parameter for deterministic testing', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey, { expiry: 1700000000 });
      expect(isExpired(pc, 1699999999)).toBe(false); // 1 second before
      expect(isExpired(pc, 1700000000)).toBe(false); // exact (not greater)
      expect(isExpired(pc, 1700000001)).toBe(true);  // 1 second after
    });
  });

  describe('getScanPrefix', () => {
    it('returns empty string for prefixSize 0', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 0 });
      expect(getScanPrefix(pc)).toBe('');
    });

    it('returns 1 hex char for prefixSize 4', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 4 });
      const prefix = getScanPrefix(pc);
      expect(prefix.length).toBe(1);
    });

    it('returns 2 hex chars for prefixSize 8', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 8 });
      const prefix = getScanPrefix(pc);
      expect(prefix.length).toBe(2);
    });

    it('returns 4 hex chars for prefixSize 16', () => {
      const pc = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 16 });
      const prefix = getScanPrefix(pc);
      expect(prefix.length).toBe(4);
    });

    it('skips the 02/03 compression byte', () => {
      // scanPubkey starts with 02 or 03, the prefix should come from the x-coordinate
      const pc = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 8 });
      const prefix = getScanPrefix(pc);
      // Verify it's not "02" or "03"
      expect(prefix).not.toBe('02');
      expect(prefix).not.toBe('03');
    });
  });
});
