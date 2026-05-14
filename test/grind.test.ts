import { describe, it, expect } from 'vitest';
import { sha256, binToHex } from '@bitauth/libauth';
import { isGrindingAvailable, grindPrefix } from '../src/grind.js';
import { generatePaycode, getScanPrefix } from '../src/paycode.js';
import { scanPubkey, spendPubkey, senderPrivkey } from './fixtures.js';

describe('isGrindingAvailable', () => {
  it('returns true when @noble/secp256k1 is installed', async () => {
    expect(await isGrindingAvailable()).toBe(true);
  });
});

describe('grindPrefix', () => {
  it('finds a matching prefix with prefixSize=4 (1 hex char)', async () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 4 });
    const targetPrefix = getScanPrefix(paycode);
    expect(targetPrefix.length).toBe(1);

    const sigHash = sha256.hash(new Uint8Array(32)); // arbitrary sighash

    // serializeInput: just return the signature itself for testing
    // (in production this would build the full scriptSig + outpoint)
    const serializeInput = (sig: Uint8Array) => sig;

    const result = await grindPrefix(paycode, senderPrivkey, sigHash, serializeInput);
    expect(result).not.toBeNull();
    expect(result!.iterations).toBeGreaterThan(0);
    expect(result!.signature.length).toBe(64); // compact format

    // Verify the match
    const hash = sha256.hash(sha256.hash(result!.signature));
    expect(binToHex(hash).slice(0, 1)).toBe(targetPrefix);
  });

  it('returns null for prefixSize=0 (no grinding needed)', async () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 0 });
    const sigHash = sha256.hash(new Uint8Array(32));
    const result = await grindPrefix(paycode, senderPrivkey, sigHash, (sig) => sig);
    expect(result).toBeNull();
  });

  it('returns null when maxIterations is 0', async () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 4 });
    const sigHash = sha256.hash(new Uint8Array(32));
    const result = await grindPrefix(paycode, senderPrivkey, sigHash, (sig) => sig, 0);
    expect(result).toBeNull();
  });

  it('produces different signatures across calls (extraEntropy)', async () => {
    const paycode = generatePaycode(scanPubkey, spendPubkey, { prefixSize: 4 });
    const sigHash = sha256.hash(new Uint8Array(32));
    const serializeInput = (sig: Uint8Array) => sig;

    const r1 = await grindPrefix(paycode, senderPrivkey, sigHash, serializeInput);
    const r2 = await grindPrefix(paycode, senderPrivkey, sigHash, serializeInput);

    expect(r1).not.toBeNull();
    expect(r2).not.toBeNull();
    // Different iterations or different signatures (overwhelmingly likely)
    expect(
      binToHex(r1!.signature) !== binToHex(r2!.signature) ||
      r1!.iterations !== r2!.iterations
    ).toBe(true);
  }, 10000);
});
