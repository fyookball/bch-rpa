import { computeSharedSecret } from './secret.js';
import { derivePaymentAddress } from './derive.js';
import { isExpired } from './paycode.js';
import type { Paycode, RpaPaymentAddress } from './types.js';

/**
 * Full sender flow: compute shared secret and derive one-time payment address(es).
 *
 * @param paycode - The receiver's decoded paycode
 * @param designatedInput - One of the sender's transaction inputs (provides ECDH key material).
 *   Only the private key is needed — the public key used for ECDH is the receiver's scanPubkey.
 * @param outputCount - Number of outputs to derive (for splitting payments). Default 1.
 * @param options - Optional settings. `ignoreExpiry` bypasses the expiry check (default false).
 * @returns Array of payment addresses at child indices 0..outputCount-1
 */
export function prepareSend(
  paycode: Paycode,
  designatedInput: {
    privkey: Uint8Array;
    outpointTxid: string;
    outpointIndex: number;
  },
  outputCount: number = 1,
  options?: { ignoreExpiry?: boolean },
): RpaPaymentAddress[] {
  if (!options?.ignoreExpiry && isExpired(paycode)) {
    throw new Error('Paycode has expired. Pass { ignoreExpiry: true } to override.');
  }
  if (!Number.isInteger(outputCount) || outputCount < 1) {
    throw new Error('outputCount must be a positive integer');
  }

  const testnet = paycode.version === 5;
  const sharedSecret = computeSharedSecret(
    designatedInput.privkey,
    paycode.scanPubkey,
    designatedInput.outpointTxid,
    designatedInput.outpointIndex,
  );

  const addresses: RpaPaymentAddress[] = [];
  for (let i = 0; i < outputCount; i++) {
    addresses.push(derivePaymentAddress(paycode.spendPubkey, sharedSecret, i, testnet));
  }
  return addresses;
}

/**
 * Select a random designated input index using CSPRNG.
 * RPA spec limits scanning to the first 30 inputs, so the designated
 * input must be within that range.
 */
export function selectDesignatedInput(inputCount: number): number {
  if (inputCount <= 0) {
    throw new Error('inputCount must be a positive integer');
  }
  const max = Math.min(inputCount, 30);
  if (max <= 1) return 0;
  // Rejection sampling to avoid modulo bias
  const limit = Math.floor(0x100000000 / max) * max;
  const array = new Uint32Array(1);
  let value: number;
  do {
    crypto.getRandomValues(array);
    value = array[0];
  } while (value >= limit);
  return value % max;
}
