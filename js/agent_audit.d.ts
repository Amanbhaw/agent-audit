// TypeScript definitions for agent-audit.
export const VERSION: string;
export const SPEC: string;

export interface Receipt {
  spec: string;
  seq: number;
  prev_hash: string;
  model_commit: string;
  input_commit: string;
  output_commit: string;
  timestamp: number;
  hash: string;
}

export interface InclusionProof {
  receipt_hash: string;
  index: number;
  tree_size: number;
  proof: string[];
  root: string;
}

export interface ConsistencyProof {
  old_size: number;
  new_size: number;
  old_root: string;
  new_root: string;
  proof: string[];
}

export interface SignedHead { root: string; size: string; signature: string; }

// commitments
export function commit(value: string | null, salt: string): string;
export function openCommitment(commitHex: string, value: string | null, salt: string): boolean;

// receipts & chain
export function createReceipt(
  seq: number, model: string, prompt: string, response: string,
  timestamp: number, prevHash?: string, salt?: string
): Receipt;
export function verifyReceipt(rec: Receipt): boolean;
export function verifyChain(chain: Receipt[]): boolean;

// RFC 6962 Merkle (transparency log)
export function merkleRoot(receiptHashes: string[]): string;
export function inclusionProof(receiptHashes: string[], index: number): string[];
export function verifyInclusion(
  receiptHash: string, index: number, treeSize: number, proof: string[], root: string
): boolean;
export function consistencyProof(receiptHashes: string[], oldSize: number): string[];
export function verifyConsistency(
  oldSize: number, newSize: number, oldRoot: string, newRoot: string, proof: string[]
): boolean;

// HMAC head signing (symmetric)
export function signHead(root: string, secretKey: string): string;
export function verifyHead(root: string, signature: string, secretKey: string): boolean;

// Ed25519 asymmetric signing (auditor verifies with public key only)
export function ed25519PublicKey(seedHex: string): string;
export function ed25519Sign(message: string, seedHex: string): string;
export function ed25519Verify(message: string, signatureHex: string, publicKeyHex: string): boolean;

export class AuditLog {
  constructor(secretKey?: string | null);
  readonly size: number;
  receipts: Receipt[];
  append(model: string, prompt: string, response: string, timestamp?: number | null, salt?: string | null): Receipt;
  head(): string;
  verify(): boolean;
  open(index: number, field: 'model' | 'prompt' | 'response', value: string): boolean;
  proveInclusion(index: number): InclusionProof;
  proveConsistency(oldSize: number): ConsistencyProof;
  signedHead(): SignedHead;
  anchor(path: string): { root: string; size: number; anchored_at: number; signature?: string };
  checkAgainstAnchor(path: string): boolean;
  toJSON(): string;
  static fromJSON(s: string): AuditLog;
}

export class FileAuditLog extends AuditLog {
  constructor(path: string, secretKey?: string | null);
  readonly path: string;
}
