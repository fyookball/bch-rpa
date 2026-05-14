import {
  decodeTransaction,
  hexToBin,
  binToHex,
  sha256,
  lockingBytecodeToCashAddress,
  encodeTransaction,
} from '@bitauth/libauth';
import type { RpaScanTransaction, RpaScanInput, RpaScanOutput } from './types.js';

/**
 * Extract a compressed public key from a P2PKH scriptSig (unlocking bytecode).
 * P2PKH scriptSig format: <sig_len> <sig> 0x21 <33-byte compressed pubkey>
 * Returns null if not a standard P2PKH input.
 */
export function extractPubkeyFromScriptSig(scriptSig: Uint8Array): Uint8Array | null {
  // Minimum: 1-byte push + some sig + 1-byte push (0x21) + 33 bytes pubkey
  if (scriptSig.length < 36) return null;

  // Check if the last 34 bytes are: 0x21 (push 33 bytes) followed by 33 bytes
  const pushBytePos = scriptSig.length - 34;
  if (scriptSig[pushBytePos] !== 0x21) return null;

  const pubkey = scriptSig.slice(pushBytePos + 1);
  // Compressed pubkey starts with 0x02 or 0x03
  if (pubkey[0] !== 0x02 && pubkey[0] !== 0x03) return null;

  return pubkey;
}

/**
 * Compute a transaction ID (double SHA256 of raw bytes, reversed to display order).
 */
function computeTxid(rawBytes: Uint8Array): string {
  const hash = sha256.hash(sha256.hash(rawBytes));
  // Reverse for display order
  const reversed = new Uint8Array(hash.length);
  for (let i = 0; i < hash.length; i++) {
    reversed[i] = hash[hash.length - 1 - i];
  }
  return binToHex(reversed);
}

/**
 * Convert a locking bytecode to a CashAddr string.
 * Returns empty string for non-standard scripts.
 */
function lockingBytecodeToAddress(bytecode: Uint8Array): string {
  const result = lockingBytecodeToCashAddress({ bytecode });
  if (typeof result === 'string') return '';
  return result.address;
}

/**
 * Parse a raw transaction hex string into an RpaScanTransaction.
 * Extracts pubkeys from P2PKH scriptSigs, computes txid, and builds output addresses.
 */
export function parseRawTransaction(txHex: string): RpaScanTransaction {
  const rawBytes = hexToBin(txHex);
  const decoded = decodeTransaction(rawBytes);
  if (typeof decoded === 'string') {
    throw new Error(`Failed to decode transaction: ${decoded}`);
  }

  const txid = computeTxid(rawBytes);

  const inputs: RpaScanInput[] = decoded.inputs.map((input) => {
    const pubkey = extractPubkeyFromScriptSig(input.unlockingBytecode); 
    const outpointTxid = binToHex(
      new Uint8Array([...input.outpointTransactionHash]),
    );

    // Serialize the full input for prefix matching
    // For raw parsing, we can reconstruct from the decoded tx
    // Build serialized input: outpoint_hash(32) + outpoint_index(4) + scriptSig_len + scriptSig + sequence(4)
    const outHash = input.outpointTransactionHash;
    const outIdx = new Uint8Array(4);
    new DataView(outIdx.buffer).setUint32(0, input.outpointIndex, true);
    const scriptLen = encodeCompactUint(input.unlockingBytecode.length);
    const seq = new Uint8Array(4);
    new DataView(seq.buffer).setUint32(0, input.sequenceNumber, true);
    const serialized = concatBytes([outHash, outIdx, scriptLen, input.unlockingBytecode, seq]);

    return {
      pubkey,
      serializedInput: serialized,
      outpointTxid,
      outpointIndex: input.outpointIndex,
    };
  });

  const outputs: RpaScanOutput[] = decoded.outputs.map((output) => ({
    address: lockingBytecodeToAddress(output.lockingBytecode),
    value: output.valueSatoshis,
  }));

  return { txid, inputs, outputs };
}

/**
 * Parse a Fulcrum verbose transaction JSON into an RpaScanTransaction.
 */
export function parseVerboseTransaction(verboseTx: {
  txid: string;
  vin: Array<{
    txid: string;
    vout: number;
    scriptSig: { hex: string };
  }>;
  vout: Array<{
    value: number;
    scriptPubKey: { hex: string; addresses?: string[] };
  }>;
}): RpaScanTransaction {
  const inputs: RpaScanInput[] = verboseTx.vin.map((vin) => {
    const scriptSigBytes = hexToBin(vin.scriptSig.hex);
    const pubkey = extractPubkeyFromScriptSig(scriptSigBytes);
    return {
      pubkey,
      serializedInput: new Uint8Array(0), // Not needed for Fulcrum-backed scanning
      outpointTxid: vin.txid,
      outpointIndex: vin.vout,
    };
  });

  const outputs: RpaScanOutput[] = verboseTx.vout.map((vout) => {
    // Convert BCH amount to satoshis using string math to avoid IEEE 754 precision loss
    const valueSatoshis = bchToSatoshis(vout.value);
    // Derive address from scriptPubKey hex
    const lockingBytecode = hexToBin(vout.scriptPubKey.hex);
    const address = vout.scriptPubKey.addresses?.[0] ?? lockingBytecodeToAddress(lockingBytecode);
    return { address, value: valueSatoshis };
  });

  return { txid: verboseTx.txid, inputs, outputs };
}

/** Convert a BCH float value to satoshis using string math to avoid IEEE 754 issues. */
function bchToSatoshis(value: number): bigint {
  // Convert to string, split on decimal point, pad/truncate to 8 decimal places
  const str = value.toFixed(8);
  const [whole, frac] = str.split('.');
  const satStr = whole + (frac ?? '').padEnd(8, '0').slice(0, 8);
  return BigInt(satStr);
}

/** Encode an integer as a Bitcoin CompactUint (varint). */
function encodeCompactUint(n: number): Uint8Array {
  if (n < 0xfd) return new Uint8Array([n]);
  if (n <= 0xffff) {
    const buf = new Uint8Array(3);
    buf[0] = 0xfd;
    new DataView(buf.buffer).setUint16(1, n, true);
    return buf;
  }
  if (n <= 0xffffffff) {
    const buf = new Uint8Array(5);
    buf[0] = 0xfe;
    new DataView(buf.buffer).setUint32(1, n, true);
    return buf;
  }
  throw new Error(`CompactUint too large: ${n}`);
}

function concatBytes(arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const result = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    result.set(a, offset);
    offset += a.length;
  }
  return result;
}
