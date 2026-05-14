import { sha256, binToHex, validateSecp256k1PrivateKey } from '@bitauth/libauth';
import { getScanPrefix } from './paycode.js';
import type { Paycode } from './types.js';

type NobleSignAsync = (msgh: Uint8Array, priv: Uint8Array, opts?: { lowS?: boolean; extraEntropy?: boolean }) => Promise<{ toCompactRawBytes(): Uint8Array }>;
let cachedNoble: { signAsync: NobleSignAsync } | null | undefined;

async function loadNoble(): Promise<{ signAsync: NobleSignAsync } | null> {
  if (cachedNoble !== undefined) return cachedNoble;
  try {
    cachedNoble = await import('@noble/secp256k1') as unknown as { signAsync: NobleSignAsync };
    return cachedNoble;
  } catch {
    cachedNoble = null;
    return null;
  }
}

/**
 * Check if prefix grinding is available.
 * Requires @noble/secp256k1 as a peer dependency (libauth signing is deterministic).
 */
export async function isGrindingAvailable(): Promise<boolean> {
  return (await loadNoble()) !== null;
}

/**
 * Grind signature until serialized input's double-SHA256 matches paycode prefix.
 * Requires @noble/secp256k1 as peer dependency for non-deterministic signing.
 *
 * **Signature format:** The callback receives and the result contains a 64-byte
 * compact signature (r || s), NOT DER-encoded. Your `serializeInput` callback is
 * responsible for DER-encoding the signature and appending the sighash byte
 * (typically 0x41 for SIGHASH_ALL|FORKID) before building the scriptSig.
 *
 * @param paycode - Decoded paycode (prefix extracted via getScanPrefix)
 * @param inputPrivkey - 32-byte private key of the designated input
 * @param sigHash - 32-byte sighash to sign
 * @param serializeInput - Callback that builds serialized input bytes from a 64-byte compact signature (r || s).
 *   Must DER-encode the signature and append the sighash byte before constructing the full scriptSig.
 * @param maxIterations - Maximum grinding attempts (default 1,000,000)
 * @returns Matching signature (64-byte compact r||s) and iteration count, or null if prefixSize is 0 or max reached
 */
export async function grindPrefix(
  paycode: Paycode,
  inputPrivkey: Uint8Array,
  sigHash: Uint8Array,
  serializeInput: (signature: Uint8Array) => Uint8Array,
  maxIterations: number = 1_000_000,
): Promise<{ signature: Uint8Array; iterations: number } | null> {
  if (!validateSecp256k1PrivateKey(inputPrivkey)) {
    throw new Error('Invalid inputPrivkey: must be a 32-byte valid secp256k1 scalar');
  }
  if (!(sigHash instanceof Uint8Array) || sigHash.length !== 32) {
    throw new Error('Invalid sigHash: must be 32 bytes');
  }

  const targetPrefix = getScanPrefix(paycode);
  if (targetPrefix === '') return null;

  const noble = await loadNoble();
  if (!noble) {
    throw new Error(
      'Prefix grinding requires @noble/secp256k1 as a peer dependency. ' +
      'Install it with: npm install @noble/secp256k1',
    );
  }

  const n = targetPrefix.length;

  for (let i = 0; i < maxIterations; i++) {
    // lowS:true is required for BCH (BIP62), extraEntropy gives nonce variation for grinding
    const sig = await noble.signAsync(sigHash, inputPrivkey, { lowS: true, extraEntropy: true });
    const sigBytes = sig.toCompactRawBytes();
    const serialized = serializeInput(sigBytes);
    const hash = sha256.hash(sha256.hash(serialized));
    const hashPrefix = binToHex(hash).slice(0, n);

    if (hashPrefix === targetPrefix) {
      return { signature: sigBytes, iterations: i + 1 };
    }
  }

  return null;
}
