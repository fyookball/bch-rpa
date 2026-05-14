import { sha256, binToHex } from '@bitauth/libauth';
import { computeSharedSecret } from './secret.js';
import { derivePaymentAddress } from './derive.js';
import type { RpaScanTransaction, RpaMatch } from './types.js';

const MAX_INPUTS_TO_SCAN = 30;

/**
 * Maximum number of child indices (output slots) to try per designated input.
 * This is an implementation limit, not a protocol requirement. If a sender calls
 * `prepareSend` with `outputCount > 10`, those addresses at child index >= 10
 * will not be found by the scanner. Increase this if your application needs
 * more outputs per input.
 */
const MAX_CHILD_INDICES = 10;

/**
 * Try a Fulcrum-filtered candidate transaction for RPA matches.
 * Fulcrum already filtered by prefix — just do ECDH trial on each input.
 */
export function tryTransaction(
  tx: RpaScanTransaction,
  scanPrivkey: Uint8Array,
  spendPubkey: Uint8Array,
  testnet: boolean = false,
): RpaMatch[] {
  const matches: RpaMatch[] = [];
  const inputLimit = Math.min(tx.inputs.length, MAX_INPUTS_TO_SCAN);

  for (let i = 0; i < inputLimit; i++) {
    const input = tx.inputs[i];
    if (!input.pubkey) continue;

    const match = tryInput(
      input.pubkey,
      input.outpointTxid,
      input.outpointIndex,
      i,
      tx.outputs,
      scanPrivkey,
      spendPubkey,
      testnet,
    );
    if (match) matches.push(match);
  }

  return matches;
}

/**
 * Batch version — process multiple Fulcrum candidates.
 */
export function tryTransactions(
  txs: RpaScanTransaction[],
  scanPrivkey: Uint8Array,
  spendPubkey: Uint8Array,
  testnet: boolean = false,
): Map<string, RpaMatch[]> {
  const results = new Map<string, RpaMatch[]>();
  for (const tx of txs) {
    const matches = tryTransaction(tx, scanPrivkey, spendPubkey, testnet);
    if (matches.length > 0) {
      results.set(tx.txid, matches);
    }
  }
  return results;
}

/**
 * Full scan with prefix matching (non-Fulcrum fallback).
 * Does prefix check first, then ECDH trial only on matching inputs.
 */
export function scanTransaction(
  tx: RpaScanTransaction,
  scanPrivkey: Uint8Array,
  spendPubkey: Uint8Array,
  prefixSize: number,
  scanPubkey: Uint8Array,
  testnet: boolean = false,
): RpaMatch[] {
  if (prefixSize === 0) {
    // No prefix filtering — try all inputs (same as tryTransaction)
    return tryTransaction(tx, scanPrivkey, spendPubkey, testnet);
  }

  // Prefix matching requires serializedInput on each input. If all inputs
  // have empty serializedInput, this is almost certainly a data source issue
  // (e.g. parseVerboseTransaction output, which doesn't include raw input data).
  const inputLimit = Math.min(tx.inputs.length, MAX_INPUTS_TO_SCAN);
  const hasAnySerialized = tx.inputs.slice(0, inputLimit).some(
    (inp) => inp.serializedInput.length > 0,
  );
  if (!hasAnySerialized) {
    throw new Error(
      'scanTransaction requires serializedInput on each input for prefix matching. ' +
      'Use parseRawTransaction() instead of parseVerboseTransaction(), or use ' +
      'tryTransaction() for Fulcrum-backed scanning.',
    );
  }

  const matches: RpaMatch[] = [];

  for (let i = 0; i < inputLimit; i++) {
    const input = tx.inputs[i];
    if (!input.pubkey) continue;

    if (!matchesPrefix(input.serializedInput, scanPubkey, prefixSize)) {
      continue;
    }

    const match = tryInput(
      input.pubkey,
      input.outpointTxid,
      input.outpointIndex,
      i,
      tx.outputs,
      scanPrivkey,
      spendPubkey,
      testnet,
    );
    if (match) matches.push(match);
  }

  return matches;
}

/**
 * Check if a serialized input's double-SHA256 matches the scan pubkey prefix.
 *
 * double_SHA256(serializedInput).hex()[0:N] === scanPubkey.hex()[2:2+N]
 * where N = prefixSize/4 (hex chars)
 */
export function matchesPrefix(
  serializedInput: Uint8Array,
  scanPubkey: Uint8Array,
  prefixSize: number,
): boolean {
  if (prefixSize === 0) return true;
  if (serializedInput.length === 0) return false;

  const n = prefixSize / 4; // hex chars to compare
  const inputHash = sha256.hash(sha256.hash(serializedInput));
  const inputPrefix = binToHex(inputHash).slice(0, n);
  const scanPrefix = binToHex(scanPubkey).slice(2, 2 + n);

  return inputPrefix === scanPrefix;
}

/**
 * Try a single input against all outputs for RPA match.
 */
function tryInput(
  inputPubkey: Uint8Array,
  outpointTxid: string,
  outpointIndex: number,
  inputIndex: number,
  outputs: RpaScanTransaction['outputs'],
  scanPrivkey: Uint8Array,
  spendPubkey: Uint8Array,
  testnet: boolean = false,
): RpaMatch | null {
  let sharedSecret: Uint8Array;
  try {
    sharedSecret = computeSharedSecret(scanPrivkey, inputPubkey, outpointTxid, outpointIndex);
  } catch {
    return null; // Invalid pubkey or ECDH failure
  }

  const matchedIndices: number[] = [];
  const matchedAddresses: string[] = [];

  // Try child index 0 first
  for (let childIndex = 0; childIndex < MAX_CHILD_INDICES; childIndex++) {
    const candidate = derivePaymentAddress(spendPubkey, sharedSecret, childIndex, testnet);
    let found = false;

    for (let o = 0; o < outputs.length; o++) {
      if (outputs[o].address === candidate.address) {
        matchedIndices.push(o);
        matchedAddresses.push(candidate.address);
        found = true;
        break;
      }
    }

    // Stop at first gap — spec requires consecutive child indices from 0
    if (!found) break;
  }

  if (matchedIndices.length === 0) return null;

  return {
    sharedSecret,
    inputIndex,
    outputIndices: matchedIndices,
    addresses: matchedAddresses,
  };
}
