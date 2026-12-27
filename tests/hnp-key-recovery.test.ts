import { describe, expect, it } from 'vitest';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import fixture from '../python/fixtures/hnp-key-recovery.json';
import { createNonceGenerator } from '../src/crypto/biased-nonce';
import { sign } from '../src/crypto/ecdsa';
import { bigIntToBytes, bytesToBigInt, bytesToHex, hexToBytes, invert, mod, sha256Digest, utf8ToBytes } from '../src/crypto/modular';
import { p256Curve } from '../src/curves/p256';
import { secp256k1Curve } from '../src/curves/secp256k1';
import {
  CHECK_LIMIT,
  INFO_LIMIT,
  KEY_BYTES,
  LEAKED_BITS,
  MAX_DIGITS,
  MAX_ROWS,
  MIN_ROWS,
  REDUCE_LIMIT,
  SIGN_LIMIT,
  WIN_SIGNATURES,
  createHnpChallenge,
  evaluateRecovery,
  explainRecovery,
  messageFor,
  readBasis,
  type Signer,
} from '../src/challenge/hnp-key-recovery';

/**
 * The rules of the Challenge game. The fixture was made with the OpenSSL command line, a separate
 * hand calculation of the signatures and an exact integer LLL, never with this lab's code.
 */
const n = BigInt(fixture.order);
const fixedKey = BigInt(fixture.private_key);
const fixedNonces = fixture.signatures.map((signature) => BigInt(signature.nonce));
const fixedPublic = hexToBytes(fixture.public_key);
const fixedGame = (signer: Signer = 'leaky-signer'): StudentGame<Uint8Array> =>
  createHnpChallenge(signer, { privateKey: fixedKey, nonces: fixedNonces });
const keyBytes = (value: bigint): Uint8Array => bigIntToBytes(value, KEY_BYTES);

type Info = { curve: string; order: string; leaked_bits: number; public_key: Uint8Array };
type Signature = { h: string; r: string; s: string };
const info = async (game: StudentGame<Uint8Array>): Promise<Info> => await game.oracles.info([]) as unknown as Info;
const signOnce = async (game: StudentGame<Uint8Array>): Promise<Signature> => await game.oracles.sign([]) as unknown as Signature;

/** The worked Python program, step for step: the lattice with weight 2^known and centered nonces. */
async function solve(game: StudentGame<Uint8Array>, count: number): Promise<Uint8Array> {
  const facts = await info(game);
  const order = BigInt(facts.order);
  const unknown = 256 - facts.leaked_bits;
  const t: bigint[] = [];
  const u: bigint[] = [];
  for (let i = 0; i < count; i += 1) {
    const signature = await signOnce(game);
    const w = invert(BigInt(signature.s), order);
    t.push(mod(BigInt(signature.r) * w, order));
    u.push(mod(BigInt(signature.h) * w - (1n << BigInt(unknown - 1)), order));
  }
  const weight = 1n << BigInt(facts.leaked_bits);
  const rows = Array.from({ length: count }, (_, i) => [
    ...Array.from({ length: count }, (_v, j) => (i === j ? weight * order : 0n)), 0n, 0n,
  ]);
  rows.push([...t.map((value) => weight * value), 1n, 0n]);
  rows.push([...u.map((value) => weight * value), 0n, order]);
  const reduced = await game.oracles.reduce(rows.map((row) => row.map(String))) as unknown as string[][];
  for (const row of reduced) {
    const last = BigInt(row.at(-1)!);
    if (last !== order && last !== -order) continue;
    const d = mod(last === order ? BigInt(row.at(-2)!) : -BigInt(row.at(-2)!), order);
    if (await game.oracles.check(keyBytes(d))) return keyBytes(d);
  }
  return new Uint8Array(KEY_BYTES);
}

/** The nonces of a game whose key the test knows, from k = s^-1 (h + r d) mod n. */
async function noncesOf(game: StudentGame<Uint8Array>, key: bigint, count: number): Promise<bigint[]> {
  const nonces: bigint[] = [];
  for (let i = 0; i < count; i += 1) {
    const { h, r, s } = await signOnce(game);
    nonces.push(mod(invert(BigInt(s), n) * (BigInt(h) + BigInt(r) * key), n));
  }
  return nonces;
}

const basisOf = (rows: readonly (readonly string[])[]): string[][] => rows.map((row) => [...row]);

describe('Nonce Lattice Challenge', () => {
  it('pins the limits and what info() discloses', async () => {
    expect([LEAKED_BITS, SIGN_LIMIT, WIN_SIGNATURES, INFO_LIMIT, REDUCE_LIMIT, CHECK_LIMIT]).toEqual([32, 12, 9, 8, 3, 64]);
    expect([MIN_ROWS, MAX_ROWS, MAX_DIGITS, KEY_BYTES]).toEqual([2, 14, 150, 32]);
    // The page says that a program that only guesses wins about 1 game in 2^250.
    expect(2 ** 256 / CHECK_LIMIT).toBe(2 ** 250);
    expect(await info(fixedGame())).toEqual({
      curve: 'secp256k1', order: fixture.order, leaked_bits: 32, public_key: fixedPublic,
    });
    expect(await info(fixedGame('rfc6979-signer'))).toEqual({
      curve: 'secp256k1', order: fixture.order, leaked_bits: 0, public_key: fixedPublic,
    });
    expect(n).toBe(secp256k1Curve.order);
    expect(messageFor(1)).toBe('nonce-lattice sample 1');
  });

  it('reproduces the OpenSSL-checked signatures, the exact LLL and RFC 6979 A.2.5', async () => {
    expect(bytesToHex(secp256k1Curve.getPublicKey(keyBytes(fixedKey), false))).toBe(fixture.public_key);
    const game = fixedGame();
    for (const expected of fixture.signatures) {
      expect(await signOnce(game)).toEqual({ h: expected.h, r: expected.r, s: expected.s });
    }
    for (const lattice of fixture.lattices) {
      expect(await createHnpChallenge('leaky-signer').oracles.reduce(basisOf(lattice.rows))).toEqual(lattice.reduced);
    }
    // The lab's own RFC 6979 nonces and signatures on P-256, against the published appendix.
    const x = BigInt(`0x${fixture.rfc6979_p256.private_key}`);
    expect(bytesToHex(p256Curve.getPublicKey(keyBytes(x), false)).toUpperCase())
      .toBe(`04${fixture.rfc6979_p256.public_x}${fixture.rfc6979_p256.public_y}`);
    const leak = { mode: 'rfc6979', bits: 0 } as const;
    const generator = createNonceGenerator(leak, p256Curve, x);
    for (const vector of fixture.rfc6979_p256.signatures) {
      const k = generator(sha256Digest(utf8ToBytes(vector.message)), 0, 0).k;
      expect(k).toBe(BigInt(`0x${vector.k}`));
      const signed = sign(x, vector.message, p256Curve, leak, 0, generator);
      expect([signed.r, signed.s]).toEqual([BigInt(`0x${vector.r}`), BigInt(`0x${vector.s}`)]);
    }
  });

  it('the fixture key comes out of 9 signatures and not out of 7', async () => {
    expect(bytesToBigInt(await solve(fixedGame(), 9))).toBe(fixedKey);
    // With 7 signatures the reduced basis holds a key that fits all 7 nonces and is still wrong.
    const seven = fixture.lattices.find((lattice) => lattice.signatures === 7)!;
    expect([seven.key_in_a_row, seven.candidates_that_fit_every_signature]).toEqual([false, 1]);
    const game = fixedGame();
    expect(await game.finish(await solve(game, 7))).toMatchObject({ won: false, title: 'No key returned' });
  });

  it('is won by the worked program in fresh games, and lost with 7 signatures or with RFC 6979', async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      const game = createHnpChallenge('leaky-signer');
      expect(await game.finish(await solve(game, 9))).toMatchObject({ won: true, title: 'Private key recovered' });
    }
    const control = createHnpChallenge('leaky-signer');
    expect(await control.finish(await solve(control, 7))).toMatchObject({ won: false });
    const defended = createHnpChallenge('rfc6979-signer');
    expect(await defended.finish(await solve(defended, 9))).toMatchObject({ won: false, title: 'No key returned' });
  });

  it('draws a new key for every game and a new 224-bit nonce for every signature', async () => {
    const keys = new Set<string>();
    for (let game = 0; game < 3; game += 1) keys.add(bytesToHex((await info(createHnpChallenge('leaky-signer'))).public_key));
    expect(keys.size).toBe(3);

    const key = 0x1234567890abcdefn;
    const nonces = await noncesOf(createHnpChallenge('leaky-signer', { privateKey: key }), key, SIGN_LIMIT);
    expect(nonces.every((k) => k > 0n && k < 1n << 224n)).toBe(true);
    expect(nonces.some((k) => k >= 1n << 216n)).toBe(true);
    expect(new Set(nonces).size).toBe(SIGN_LIMIT);
    const again = await noncesOf(createHnpChallenge('leaky-signer', { privateKey: key }), key, 3);
    expect(again.some((k) => nonces.includes(k))).toBe(false);

    // The Defender signer: RFC 6979 nonces, no known bits.
    const defended = await noncesOf(createHnpChallenge('rfc6979-signer', { privateKey: key }), key, 4);
    const rfc = createNonceGenerator({ mode: 'rfc6979', bits: 0 }, secp256k1Curve, key);
    expect(defended).toEqual([1, 2, 3, 4].map((i) => rfc(sha256Digest(utf8ToBytes(messageFor(i))), 0, 0).k));
    expect(defended.some((k) => k >= 1n << 240n)).toBe(true);
  });

  it('needs the right key and at most 9 signatures, each on its own', async () => {
    const conditions = (value: bigint, used: number): unknown => {
      const { inRange, keyMatches, fewEnough, won } = evaluateRecovery(keyBytes(value), fixedPublic, used);
      return { inRange, keyMatches, fewEnough, won };
    };
    const all = { inRange: true, keyMatches: true, fewEnough: true, won: true };
    expect(conditions(fixedKey, 9)).toEqual(all);
    expect(conditions(fixedKey, 1)).toEqual(all);
    expect(conditions(fixedKey, 10)).toEqual({ ...all, fewEnough: false, won: false });
    expect(conditions(fixedKey + 1n, 9)).toEqual({ ...all, keyMatches: false, won: false });
    expect(conditions(n - fixedKey, 9)).toEqual({ ...all, keyMatches: false, won: false });
    expect(conditions(0n, 9)).toEqual({ inRange: false, keyMatches: false, fewEnough: true, won: false });
    expect(conditions(n, 9)).toEqual({ inRange: false, keyMatches: false, fewEnough: true, won: false });
    expect(conditions(n + 1n, 9)).toEqual({ inRange: false, keyMatches: false, fewEnough: true, won: false });

    // A small key plus n still fits in 32 bytes. It is not the key, for the judge or for oracle.check.
    const small = 12_345n;
    const game = createHnpChallenge('leaky-signer', { privateKey: small });
    const publicKey = (await info(game)).public_key;
    expect(await game.oracles.check(keyBytes(small))).toBe(true);
    expect(await game.oracles.check(keyBytes(small + n))).toBe(false);
    expect(evaluateRecovery(keyBytes(small + n), publicKey, 9)).toMatchObject({ inRange: false, keyMatches: false });
    expect(await game.oracles.check(keyBytes(small + 1n))).toBe(false);
    expect(await game.oracles.check(keyBytes(0n))).toBe(false);
  });

  it('counts every signature that the program asked for', async () => {
    for (const [count, title] of [[9, 'Private key recovered'], [10, 'Right key, but too many signatures']] as const) {
      const game = fixedGame();
      for (let i = 0; i < count; i += 1) await signOnce(game);
      expect(await game.finish(keyBytes(fixedKey))).toMatchObject({ won: count === 9, title });
    }
    const none = fixedGame();
    expect(await none.finish(keyBytes(fixedKey))).toMatchObject({ won: true, detail: expect.stringContaining('asked for 0 signatures') });
  });

  it('names the first thing that went wrong in plain words', () => {
    const explain = (value: bigint, used: number): string => {
      const { title, detail } = explainRecovery(evaluateRecovery(keyBytes(value), fixedPublic, used));
      return `${title}: ${detail}`;
    };
    expect(explain(fixedKey, 9)).toBe("Private key recovered: d·G is the signer's public key. Your program asked for 9 signatures, and a win allows at most 9.");
    expect(explain(fixedKey, 1)).toContain('asked for 1 signature,');
    expect(explain(fixedKey, 12)).toBe("Right key, but too many signatures: d·G is the signer's public key, but your program asked for 12 signatures. A win needs at most 9.");
    expect(explain(fixedKey + 1n, 12)).toBe("Wrong key: d·G is not the signer's public key. Your program asked for 12 signatures.");
    expect(explain(0n, 7)).toBe('No key returned: Your program returned 32 zero bytes, which is the number 0. A private key is a number from 1 to n - 1. Your program asked for 7 signatures.');
    expect(explain(n, 1)).toBe('Not a private key: The 32 bytes are a number that is n or larger. A private key is a number from 1 to n - 1, where n is the "order" in oracle.info(). Your program asked for 1 signature.');
  });

  it('stops the game on a wrong return type, a wrong argument or too many calls', async () => {
    const game = fixedGame();
    expect(game.parseResult(keyBytes(fixedKey))).toEqual(keyBytes(fixedKey));
    expect(() => game.parseResult(new Uint8Array(31))).toThrow(/must return the private key as 32 bytes.*returned 31 bytes/);
    expect(() => game.parseResult(new Uint8Array(33))).toThrow(/returned 33 bytes/);
    for (const [wrong, what] of [[12345, 'a number'], ['00ff', 'text'], [true, 'True or False'], [[1, 2], 'a list'], [{ d: 1 }, 'a dictionary']] as const) {
      expect(() => game.parseResult(wrong)).toThrow(`d.to_bytes(32, "big"), but it returned ${what}.`);
    }

    const ends = async (call: (game: StudentGame<Uint8Array>) => Promise<unknown>, says: RegExp): Promise<void> => {
      const fresh = fixedGame();
      await expect(call(fresh)).rejects.toThrow(says);
      await expect(fresh.oracles.info([])).rejects.toThrow(/ended/);
    };
    await ends((g) => g.oracles.info('please'), /oracle\.info\(\) with nothing between the parentheses/);
    await ends((g) => g.oracles.info(null), /oracle\.info\(\) with nothing between the parentheses/);
    await ends((g) => g.oracles.sign(3), /oracle\.sign\(\) with nothing between the parentheses/);
    await ends((g) => g.oracles.check(new Uint8Array(31)), /oracle\.check takes one key as 32 bytes/);
    await ends((g) => g.oracles.check([1, 2, 3]), /oracle\.check takes one key as 32 bytes/);
    await ends(async (g) => { for (let i = 0; i <= SIGN_LIMIT; i += 1) await g.oracles.sign([]); }, /allows 12 oracle calls.*call number 13 \(oracle\.sign\)/);
    await ends(async (g) => { for (let i = 0; i <= INFO_LIMIT; i += 1) await g.oracles.info([]); }, /at most 8 calls to oracle\.info\(\)/);
    await ends(async (g) => { for (let i = 0; i <= CHECK_LIMIT; i += 1) await g.oracles.check(new Uint8Array(32)); }, /at most 64 calls to oracle\.check\(\)/);
    const small = [['5', '0'], ['3', '1']];
    await ends(async (g) => { for (let i = 0; i <= REDUCE_LIMIT; i += 1) await g.oracles.reduce(small); }, /at most 3 calls to oracle\.reduce\(\)/);
    // The exact integer LLL of the fixture tool gives the same rows for this small basis.
    expect(await fixedGame().oracles.reduce(small)).toEqual([['-2', '1'], ['1', '2']]);
  });

  it('refuses a basis that is not a square list of whole numbers as text', async () => {
    const big = (digits: number): string => `-${'9'.repeat(digits)}`;
    const square = (size: number): string[][] => Array.from({ length: size }, (_, r) =>
      Array.from({ length: size }, (_v, c) => (r === c ? '1' : '0')));
    expect(readBasis(square(MIN_ROWS))).toEqual([[1n, 0n], [0n, 1n]]);
    expect(readBasis(square(MAX_ROWS))).toHaveLength(14);
    expect(readBasis([[big(150), '0'], ['0', '1']])[0]![0]).toBe(-(10n ** 150n - 1n));
    const refusals: [unknown, RegExp][] = [
      ['5', /takes one list of rows/],
      [[['1']], /from 2 to 14 rows, but your basis has 1/],
      [square(15), /from 2 to 14 rows, but your basis has 15/],
      [[['1', '0'], '0 1'], /Row 2 of your basis is not a list/],
      [[['1', '0', '0'], ['0', '1', '0']], /must be square: 2 rows of 2 numbers each\. Row 1 has 3 numbers/],
      [[['1', '0'], ['0']], /Row 2 has 1 numbers/],
      [[[1, 0], [0, 1]], /Row 1, number 1 of your basis is not a whole number written as text/],
      [[['1', '0'], ['0', '1.5']], /Row 2, number 2 .* Write str\(x\)/],
      [[['1', '0'], ['0', '+1']], /Row 2, number 2/],
      [[['1', '0'], ['0', '0x1']], /Row 2, number 2/],
      [[['1', ' 0'], ['0', '1']], /Row 1, number 2/],
      [[[big(151), '0'], ['0', '1']], /Row 1, number 1 of your basis has 151 digits\. oracle\.reduce takes at most 150/],
      [[['1', '2'], ['2', '4']], /not linearly independent/],
      [[['0', '0'], ['0', '0']], /not linearly independent/],
    ];
    for (const [raw, says] of refusals) expect(() => readBasis(raw), String(says)).toThrow(says);
    await expect(fixedGame().oracles.reduce([['1', '2'], ['2', '4']])).rejects.toThrow(/not linearly independent/);
  });

  it('records the conditions with the result', async () => {
    const game = fixedGame();
    for (let i = 0; i < 9; i += 1) await signOnce(game);
    await game.oracles.check(keyBytes(fixedKey));
    const outcome = await game.finish(keyBytes(fixedKey));
    expect(outcome.record).toEqual({
      exercise: 'leaky-signer',
      leaked_bits: 32,
      signatures_used: 9,
      signatures_allowed_for_a_win: 9,
      returned_key: bytesToHex(keyBytes(fixedKey)),
      public_key: fixture.public_key,
      key_in_range: true,
      key_matches_public_key: true,
      few_enough_signatures: true,
      reduce_calls: 0,
      check_calls: 1,
    });
    expect(outcome.queries.map((query) => query.method)).toEqual([...Array(9).fill('sign'), 'check (public)']);
  });
});
