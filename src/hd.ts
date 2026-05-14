import { deriveHdPrivateNodeChild, secp256k1 } from '@bitauth/libauth';
import type { HdPrivateNodeValid } from '@bitauth/libauth';

/**
 * Derive RPA scan and spend keypairs from an HD account node.
 *
 * Default convention: chain 2 = RPA keys (0=receive, 1=change, 2=rpa).
 *   scan  = accountNode/2/0
 *   spend = accountNode/2/1
 *
 * Given Selene's default path m/44'/145'/0', this produces:
 *   scan  = m/44'/145'/0'/2/0
 *   spend = m/44'/145'/0'/2/1
 *
 * This is a wallet convention, not a protocol requirement. Other wallets may
 * use different derivation paths. Use the `options` parameter to customize indices.
 */
export function deriveRpaKeys(
  accountNode: HdPrivateNodeValid,
  options?: { chainIndex?: number; scanIndex?: number; spendIndex?: number },
): {
  scanPrivkey: Uint8Array;
  scanPubkey: Uint8Array;
  spendPrivkey: Uint8Array;
  spendPubkey: Uint8Array;
} {
  const chainIndex = options?.chainIndex ?? 2;
  const scanIndex = options?.scanIndex ?? 0;
  const spendIndex = options?.spendIndex ?? 1;

  const rpaChain = deriveHdPrivateNodeChild(accountNode, chainIndex);
  if (typeof rpaChain === 'string') {
    throw new Error(`HD derivation failed for chain ${chainIndex}: ${rpaChain}`);
  }
  const scanNode = deriveHdPrivateNodeChild(rpaChain, scanIndex);
  if (typeof scanNode === 'string') {
    throw new Error(`HD derivation failed for scan key (${chainIndex}/${scanIndex}): ${scanNode}`);
  }
  const spendNode = deriveHdPrivateNodeChild(rpaChain, spendIndex);
  if (typeof spendNode === 'string') {
    throw new Error(`HD derivation failed for spend key (${chainIndex}/${spendIndex}): ${spendNode}`);
  }

  const scanPubkey = secp256k1.derivePublicKeyCompressed(scanNode.privateKey);
  if (typeof scanPubkey === 'string') {
    throw new Error(`Failed to derive scan pubkey: ${scanPubkey}`);
  }
  const spendPubkey = secp256k1.derivePublicKeyCompressed(spendNode.privateKey);
  if (typeof spendPubkey === 'string') {
    throw new Error(`Failed to derive spend pubkey: ${spendPubkey}`);
  }

  return {
    scanPrivkey: scanNode.privateKey,
    scanPubkey,
    spendPrivkey: spendNode.privateKey,
    spendPubkey,
  };
}
