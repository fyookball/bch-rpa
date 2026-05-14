import {
  secp256k1,
  binToHex,
} from '@bitauth/libauth';
import type { Paycode } from './types.js';

const PAYLOAD_SIZE = 72;
const VALID_PREFIX_SIZES = [0, 4, 8, 12, 16];
const VALID_VERSIONS = [1, 5];

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

function prefixExpand(prefix: string): number[] {
  return [...prefix].map((c) => c.charCodeAt(0) & 0x1f).concat([0]);
}

function polymod(values: number[]): bigint {
  let c = 1n;
  for (const d of values) {
    const c0 = c >> 35n;
    c = ((c & 0x07ffffffffn) << 5n) ^ BigInt(d);

    if (c0 & 1n) c ^= 0x98f2bc8e61n;
    if (c0 & 2n) c ^= 0x79b76d99e2n;
    if (c0 & 4n) c ^= 0xf33e5fb3c4n;
    if (c0 & 8n) c ^= 0xae2eabe2a8n;
    if (c0 & 16n) c ^= 0x1e4f43e470n;
  }
  return c ^ 1n;
}

function convertBits(
  data: Uint8Array | number[],
  fromBits: number,
  toBits: number,
  pad: boolean,
): number[] {
  let acc = 0;
  let bits = 0;
  const ret: number[] = [];
  const maxv = (1 << toBits) - 1;
  const maxAcc = (1 << (fromBits + toBits - 1)) - 1;

  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) {
      throw new Error('Invalid value for convertBits');
    }

    acc = ((acc << fromBits) | value) & maxAcc;
    bits += fromBits;

    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >> bits) & maxv);
    }
  }

  if (pad) {
    if (bits > 0) {
      ret.push((acc << (toBits - bits)) & maxv);
    }
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv)) {
    throw new Error('Invalid padding in convertBits');
  }

  return ret;
}

function createChecksum(prefix: string, data: number[]): number[] {
  const values = [...prefixExpand(prefix), ...data, ...new Array(8).fill(0)];
  const mod = polymod(values);

  return Array.from({ length: 8 }, (_, i) =>
    Number((mod >> BigInt(5 * (7 - i))) & 31n)
  );
}

function verifyChecksum(prefix: string, dataWithChecksum: number[]): boolean {
  return polymod([...prefixExpand(prefix), ...dataWithChecksum]) === 0n;
}

function encodeRpaAddress(prefix: string, payload: Uint8Array): string {
  const data = convertBits(payload, 8, 5, true);
  const checksum = createChecksum(prefix, data);
  const encoded = [...data, ...checksum].map((v) => CHARSET[v]).join('');
  return `${prefix}:${encoded}`;
}

function decodeRpaAddress(encoded: string): { prefix: string; payload: Uint8Array } {
  const lower = encoded.toLowerCase();

  if (encoded !== lower && encoded !== encoded.toUpperCase()) {
    throw new Error('Mixed-case paycode');
  }

  const split = lower.split(':');
  if (split.length !== 2 || split[0].length === 0 || split[1].length === 0) {
    throw new Error('Invalid paycode format');
  }

  const [prefix, dataPart] = split;
  const values = [...dataPart].map((c) => {
    const index = CHARSET.indexOf(c);
    if (index === -1) {
      throw new Error(`Invalid paycode character: ${c}`);
    }
    return index;
  });

  if (values.length < 8) {
    throw new Error('Invalid paycode checksum length');
  }

  if (!verifyChecksum(prefix, values)) {
    throw new Error('Invalid paycode checksum');
  }

  const data = values.slice(0, -8);
  const payload = new Uint8Array(convertBits(data, 5, 8, false));

  return { prefix, payload };
}

export function generatePaycode(
  scanPubkey: Uint8Array,
  spendPubkey: Uint8Array,
  options?: { prefixSize?: number; expiry?: number; testnet?: boolean },
): Paycode {
  const paycode: Paycode = {
    version: options?.testnet ? 5 : 1,
    prefixSize: options?.prefixSize ?? 0,
    scanPubkey: new Uint8Array(scanPubkey),
    spendPubkey: new Uint8Array(spendPubkey),
    expiry: options?.expiry ?? 0,
  };

  const validation = validatePaycode(paycode);
  if (!validation.valid) {
    throw new Error(`Invalid paycode: ${validation.error}`);
  }

  return paycode;
}

export function encodePaycode(paycode: Paycode): string {
  const validation = validatePaycode(paycode);
  if (!validation.valid) {
    throw new Error(`Invalid paycode: ${validation.error}`);
  }

  const payload = new Uint8Array(PAYLOAD_SIZE);
  payload[0] = paycode.version;
  payload[1] = paycode.prefixSize;
  payload.set(paycode.scanPubkey, 2);
  payload.set(paycode.spendPubkey, 35);

  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  view.setUint32(68, paycode.expiry, false);

  const prefix = paycode.version === 5 ? 'paycodetest' : 'paycode';
  return encodeRpaAddress(prefix, payload);
}

export function decodePaycode(encoded: string): Paycode {
  const { prefix, payload } = decodeRpaAddress(encoded);

  if (payload.length !== PAYLOAD_SIZE) {
    throw new Error(`Invalid paycode payload size: expected ${PAYLOAD_SIZE}, got ${payload.length}`);
  }

  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);

  const paycode: Paycode = {
    version: payload[0],
    prefixSize: payload[1],
    scanPubkey: payload.slice(2, 35),
    spendPubkey: payload.slice(35, 68),
    expiry: view.getUint32(68, false),
  };

  if (prefix === 'paycodetest' && paycode.version !== 5) {
    throw new Error('Invalid paycodetest version');
  }

  if (prefix === 'paycode' && paycode.version !== 1) {
    throw new Error('Invalid paycode version');
  }

  const validation = validatePaycode(paycode);
  if (!validation.valid) {
    throw new Error(`Invalid paycode: ${validation.error}`);
  }

  return paycode;
}

export function validatePaycode(paycode: Paycode): { valid: boolean; error?: string } {
  if (!VALID_VERSIONS.includes(paycode.version)) {
    return { valid: false, error: `Invalid version: ${paycode.version}` };
  }

  if (!VALID_PREFIX_SIZES.includes(paycode.prefixSize)) {
    return { valid: false, error: `Invalid prefixSize: ${paycode.prefixSize}` };
  }

  if (paycode.scanPubkey.length !== 33) {
    return { valid: false, error: 'scanPubkey must be 33 bytes' };
  }

  if (paycode.spendPubkey.length !== 33) {
    return { valid: false, error: 'spendPubkey must be 33 bytes' };
  }

  if (!secp256k1.validatePublicKey(paycode.scanPubkey)) {
    return { valid: false, error: 'Invalid scanPubkey' };
  }

  if (!secp256k1.validatePublicKey(paycode.spendPubkey)) {
    return { valid: false, error: 'Invalid spendPubkey' };
  }

  return { valid: true };
}

export function isExpired(paycode: Paycode, now?: number): boolean {
  if (paycode.expiry === 0) return false;
  return (now ?? Math.floor(Date.now() / 1000)) > paycode.expiry;
}

export function getScanPrefix(paycode: Paycode): string {
  if (paycode.prefixSize === 0) return '';

  const hex = binToHex(paycode.scanPubkey);

  return hex.slice(2, 2 + paycode.prefixSize / 4);
}
