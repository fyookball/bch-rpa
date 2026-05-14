import {
  secp256k1,
  sha256,
  binToBigIntUintBE,
  bigIntToBinUintBE,
  utf8ToBin,
  validateSecp256k1PrivateKey,
} from '@bitauth/libauth';

/**
 * Compute the RPA shared secret between a private key and public key,
 * bound to a specific outpoint.
 *
 * Implements the 10-step algorithm from the RPA spec:
 * 1. ECDH point multiplication
 * 2-3. Extract x-coordinate as 33 bytes big-endian
 * 4-5. SHA256 the x-coord, convert to BigInt
 * 6-7. SHA256 the outpoint string, convert to BigInt
 * 8-9. Add the two BigInts (arbitrary precision), convert to bytes
 * 10. SHA256 the sum → 32-byte shared secret
 */
export function computeSharedSecret(
  privateKey: Uint8Array,
  publicKey: Uint8Array,
  outpointTxid: string,
  outpointIndex: number,
): Uint8Array {
  if (!validateSecp256k1PrivateKey(privateKey)) {
    throw new Error('Invalid private key: must be a 32-byte valid secp256k1 scalar');
  }
  if (!secp256k1.validatePublicKey(publicKey)) {
    throw new Error('Invalid public key: must be a 33-byte compressed secp256k1 point');
  }
  if (typeof outpointTxid !== 'string' || outpointTxid.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(outpointTxid)) {
    throw new Error('Invalid outpointTxid: must be a 64-character hex string');
  }
  if (!Number.isInteger(outpointIndex) || outpointIndex < 0) {
    throw new Error('Invalid outpointIndex: must be a non-negative integer');
  }

  // Normalize to lowercase — the RPA spec hashes the outpoint string as UTF-8,
  // so case differences produce different shared secrets and lost funds.
  const normalizedTxid = outpointTxid.toLowerCase();

  // Step 1: ECDH point multiplication → compressed pubkey (33 bytes)
  // Deliberate use of mulTweakPublicKeyCompressed for ECDH: this computes
  // privateKey * publicKey (point scalar multiplication), which is the same
  // as standard ECDH. libauth doesn't expose a dedicated ECDH function, but
  // the tweak multiply operation is mathematically identical when the "tweak"
  // is the private key scalar.
  const ecdhResult = secp256k1.mulTweakPublicKeyCompressed(publicKey, privateKey);
  if (typeof ecdhResult === 'string') {
    throw new Error(`ECDH failed: ${ecdhResult}`);
  }

  // Steps 2-3: Extract x-coordinate (bytes 1..33 of compressed pubkey)
  // Then left-pad to 33 bytes with 0x00 (matching EC reference: ecdh_x.to_bytes(33, big-endian))
  const xCoord = ecdhResult.slice(1); // 32 bytes
  const ecdhXBytes33 = new Uint8Array(33);
  ecdhXBytes33.set(xCoord, 1); // offset 1 → first byte is 0x00

  // Step 4: SHA256(ecdh_x_bytes_33)
  const shaEcdh = sha256.hash(ecdhXBytes33);

  // Step 5: Convert to BigInt
  const shaEcdhInt = binToBigIntUintBE(shaEcdh);

  // Step 6: SHA256 of outpoint string (txid + index as UTF-8)
  const outpointString = normalizedTxid + String(outpointIndex);
  const outpointBytes = utf8ToBin(outpointString);
  const outpointHash = sha256.hash(outpointBytes);

  // Step 7: Convert to BigInt
  const outpointInt = binToBigIntUintBE(outpointHash);

  // Step 8: Arbitrary-precision addition (may exceed 256 bits)
  const grandSum = shaEcdhInt + outpointInt;

  // Step 9: Convert to bytes (dynamic length)
  const grandBytes = bigIntToBinUintBE(grandSum);

  // Step 10: SHA256 → 32-byte shared secret
  return sha256.hash(grandBytes);
}
