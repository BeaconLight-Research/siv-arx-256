export function arxPermute20(st: bigint[]): void;
export function seal(
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): { tag: Uint8Array; ciphertext: Uint8Array };
export function open(
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  tag: Uint8Array,
  ciphertext: Uint8Array,
): Uint8Array | null;
export function bytesToHex(bytes: Uint8Array): string;
export function hexToBytes(hex: string): Uint8Array;
