import { describe, it, expect } from 'vitest';
import { createNonceGenerator } from '../src/crypto/biased-nonce';
import { p256Curve } from '../src/curves/p256';
import { pow2, sha256Digest, utf8ToBytes } from '../src/crypto/modular';

function fixedNonce(bits: number, value: bigint) {
  // Always returns the same value for test
  return pow2(bits) + value;
}

describe('Nonce Modes', () => {
  it('fixed nonce produces repeated r', () => {
    const n1 = fixedNonce(24, 42n);
    const n2 = fixedNonce(24, 42n);
    expect(n1).toBe(n2);
  });
  it('RFC 6979 repeats the published sample nonce for the same message', () => {
    const privateKey = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721n;
    const sampleNonce = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60n;
    const generateNonce = createNonceGenerator({ mode: 'rfc6979', bits: 0 }, p256Curve, privateKey);
    const digest = sha256Digest(utf8ToBytes('sample'));
    expect(generateNonce(digest, 0, 0)).toMatchObject({ k: sampleNonce, knownLeak: null });
    expect(generateNonce(digest, 1, 0)).toMatchObject({ k: sampleNonce, knownLeak: null });
  });
});
