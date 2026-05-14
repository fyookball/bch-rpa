import { describe, it, expect } from 'vitest';
import {
  binToHex,
  encodeTransaction,
  sha256,
} from '@bitauth/libauth';
import {
  extractPubkeyFromScriptSig,
  parseRawTransaction,
  parseVerboseTransaction,
} from '../src/parse.js';
import { scanPubkey as testPubkey } from './fixtures.js';

describe('extractPubkeyFromScriptSig', () => {
  it('extracts pubkey from standard P2PKH scriptSig', () => {
    // Construct a mock P2PKH scriptSig: <push 72> <72-byte sig> <push 33> <33-byte pubkey>
    const sig = new Uint8Array(72).fill(0xaa);
    const scriptSig = new Uint8Array(1 + 72 + 1 + 33);
    scriptSig[0] = 72; // push 72 bytes
    scriptSig.set(sig, 1);
    scriptSig[73] = 0x21; // push 33 bytes
    scriptSig.set(testPubkey, 74);

    const result = extractPubkeyFromScriptSig(scriptSig);
    expect(result).not.toBeNull();
    expect(binToHex(result!)).toBe(binToHex(testPubkey));
  });

  it('extracts pubkey from shorter signature (71 bytes)', () => {
    const sig = new Uint8Array(71).fill(0xbb);
    const scriptSig = new Uint8Array(1 + 71 + 1 + 33);
    scriptSig[0] = 71;
    scriptSig.set(sig, 1);
    scriptSig[72] = 0x21;
    scriptSig.set(testPubkey, 73);

    const result = extractPubkeyFromScriptSig(scriptSig);
    expect(result).not.toBeNull();
    expect(binToHex(result!)).toBe(binToHex(testPubkey));
  });

  it('returns null for too-short scriptSig', () => {
    const scriptSig = new Uint8Array(10);
    expect(extractPubkeyFromScriptSig(scriptSig)).toBeNull();
  });

  it('returns null for non-P2PKH scriptSig (no 0x21 push)', () => {
    const scriptSig = new Uint8Array(100).fill(0);
    expect(extractPubkeyFromScriptSig(scriptSig)).toBeNull();
  });

  it('returns null if extracted key has wrong prefix byte', () => {
    // Create scriptSig with 0x21 push but invalid pubkey prefix
    const scriptSig = new Uint8Array(1 + 72 + 1 + 33);
    scriptSig[0] = 72;
    scriptSig[73] = 0x21;
    scriptSig[74] = 0x04; // Uncompressed prefix
    expect(extractPubkeyFromScriptSig(scriptSig)).toBeNull();
  });
});

describe('parseRawTransaction', () => {
  it('parses a constructed raw transaction', () => {
    // Build a minimal valid transaction with one P2PKH input
    const fakeSig = new Uint8Array(72).fill(0xab);
    const unlockingBytecode = new Uint8Array(1 + 72 + 1 + 33);
    unlockingBytecode[0] = 72;
    unlockingBytecode.set(fakeSig, 1);
    unlockingBytecode[73] = 0x21;
    unlockingBytecode.set(testPubkey, 74);

    const prevTxHash = new Uint8Array(32).fill(0x11); // internal byte order

    // P2PKH locking bytecode: OP_DUP OP_HASH160 OP_PUSH20 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
    const pubkeyHash = new Uint8Array(20).fill(0x22);
    const lockingBytecode = new Uint8Array([
      0x76, 0xa9, 0x14, ...pubkeyHash, 0x88, 0xac,
    ]);

    const tx = {
      version: 2,
      inputs: [{
        outpointTransactionHash: prevTxHash,
        outpointIndex: 0,
        unlockingBytecode,
        sequenceNumber: 0xffffffff,
      }],
      outputs: [{
        lockingBytecode,
        valueSatoshis: 100000n,
      }],
      locktime: 0,
    };

    const rawBytes = encodeTransaction(tx);
    const txHex = binToHex(rawBytes);
    const parsed = parseRawTransaction(txHex);

    expect(parsed.txid).toHaveLength(64);
    expect(parsed.inputs.length).toBe(1);
    expect(parsed.inputs[0].pubkey).not.toBeNull();
    expect(binToHex(parsed.inputs[0].pubkey!)).toBe(binToHex(testPubkey));
    // outpointTxid should be the reversed hex of prevTxHash
    expect(parsed.inputs[0].outpointTxid).toBe(binToHex(new Uint8Array([...prevTxHash].reverse())));
    expect(parsed.inputs[0].outpointIndex).toBe(0);
    expect(parsed.outputs.length).toBe(1);
    expect(parsed.outputs[0].value).toBe(100000n);
    expect(parsed.outputs[0].address).toMatch(/^bitcoincash:/);
  });

  it('computes correct txid (double SHA256, reversed)', () => {
    // Create a simple tx and verify txid
    const unlocking = new Uint8Array(1 + 72 + 1 + 33);
    unlocking[0] = 72;
    unlocking[73] = 0x21;
    unlocking.set(testPubkey, 74);

    const tx = {
      version: 1,
      inputs: [{
        outpointTransactionHash: new Uint8Array(32),
        outpointIndex: 0,
        unlockingBytecode: unlocking,
        sequenceNumber: 0xffffffff,
      }],
      outputs: [{
        lockingBytecode: new Uint8Array([0x76, 0xa9, 0x14, ...new Uint8Array(20), 0x88, 0xac]),
        valueSatoshis: 50000n,
      }],
      locktime: 0,
    };

    const rawBytes = encodeTransaction(tx);
    const parsed = parseRawTransaction(binToHex(rawBytes));

    // Manual txid computation
    const hash = sha256.hash(sha256.hash(rawBytes));
    const reversed = new Uint8Array([...hash].reverse());
    expect(parsed.txid).toBe(binToHex(reversed));
  });
});

describe('parseVerboseTransaction', () => {
  it('parses verbose transaction JSON', () => {
    // Construct a mock P2PKH scriptSig hex
    const fakeSig = new Uint8Array(72).fill(0xab);
    const scriptSigBytes = new Uint8Array(1 + 72 + 1 + 33);
    scriptSigBytes[0] = 72;
    scriptSigBytes.set(fakeSig, 1);
    scriptSigBytes[73] = 0x21;
    scriptSigBytes.set(testPubkey, 74);

    const verbose = {
      txid: 'aabbccdd00112233aabbccdd00112233aabbccdd00112233aabbccdd00112233',
      vin: [{
        txid: '1111111111111111111111111111111111111111111111111111111111111111',
        vout: 0,
        scriptSig: { hex: binToHex(scriptSigBytes) },
      }],
      vout: [{
        value: 0.001,
        scriptPubKey: {
          hex: binToHex(new Uint8Array([0x76, 0xa9, 0x14, ...new Uint8Array(20).fill(0x22), 0x88, 0xac])),
        },
      }],
    };

    const parsed = parseVerboseTransaction(verbose);
    expect(parsed.txid).toBe(verbose.txid);
    expect(parsed.inputs.length).toBe(1);
    expect(parsed.inputs[0].pubkey).not.toBeNull();
    expect(binToHex(parsed.inputs[0].pubkey!)).toBe(binToHex(testPubkey));
    expect(parsed.inputs[0].outpointTxid).toBe(verbose.vin[0].txid);
    expect(parsed.inputs[0].outpointIndex).toBe(0);
    expect(parsed.outputs.length).toBe(1);
    expect(parsed.outputs[0].value).toBe(100000n);
    // serializedInput should be empty for verbose parsing
    expect(parsed.inputs[0].serializedInput.length).toBe(0);
  });

  it('uses scriptPubKey addresses when available', () => {
    const scriptSigBytes = new Uint8Array(1 + 72 + 1 + 33);
    scriptSigBytes[0] = 72;
    scriptSigBytes[73] = 0x21;
    scriptSigBytes.set(testPubkey, 74);

    const verbose = {
      txid: 'aabbccdd00112233aabbccdd00112233aabbccdd00112233aabbccdd00112233',
      vin: [{
        txid: '1111111111111111111111111111111111111111111111111111111111111111',
        vout: 0,
        scriptSig: { hex: binToHex(scriptSigBytes) },
      }],
      vout: [{
        value: 0.001,
        scriptPubKey: {
          hex: '76a914000000000000000000000000000000000000000088ac',
          addresses: ['bitcoincash:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0a0u9dqx'],
        },
      }],
    };

    const parsed = parseVerboseTransaction(verbose);
    expect(parsed.outputs[0].address).toBe('bitcoincash:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0a0u9dqx');
  });
});
