export interface Paycode {
  version: number;           // 1=mainnet, 5=testnet
  prefixSize: number;        // 0, 4, 8, 12, or 16 bits
  scanPubkey: Uint8Array;    // 33 bytes compressed
  spendPubkey: Uint8Array;   // 33 bytes compressed
  expiry: number;            // UNIX timestamp, 0 = no expiry
}

export interface RpaSharedSecret {
  secret: Uint8Array;        // 32 bytes
  designatedInputIndex: number;
}

export interface RpaPaymentAddress {
  address: string;           // CashAddr
  pubkey: Uint8Array;        // Compressed pubkey
  childIndex: number;        // CKD index (0, 1, 2...)
  sharedSecret: Uint8Array;  // For receiver to derive spending key
}

export interface RpaMatch {
  sharedSecret: Uint8Array;
  inputIndex: number;
  outputIndices: number[];   // May match multiple outputs
  addresses: string[];
}

export interface RpaScanInput {
  pubkey: Uint8Array | null; // Input's embedded pubkey (null if not P2PKH)
  serializedInput: Uint8Array; // For prefix matching (only needed for self-scanning)
  outpointTxid: string;     // Previous tx hash (hex)
  outpointIndex: number;    // Previous output index
}

export interface RpaScanOutput {
  address: string;           // CashAddr
  value: bigint;
}

export interface RpaScanTransaction {
  txid: string;              // Transaction hash (hex)
  inputs: RpaScanInput[];
  outputs: RpaScanOutput[];
}

export interface FulcrumRpaHistoryItem {
  tx_hash: string;
  height: number;
}
