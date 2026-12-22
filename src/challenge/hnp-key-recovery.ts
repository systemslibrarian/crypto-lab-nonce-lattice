/**
 * Challenge game: recover a signer's ECDSA private key from signatures whose nonces have
 * known top bits, with a hidden-number lattice that the student builds.
 *
 * Every game makes a new private key with the lab's `randomScalar` and signs with the lab's own
 * `sign` and `createNonceGenerator`: leak mode "msb" with 32 bits for the leaky signer, and leak
 * mode "rfc6979" (the page's Defender control) for the second exercise. `oracle.reduce` runs the
 * lab's own `lllReduce`, the reduction of the "Reduce" step. The answer is judged with the
 * curve's `getPublicKey`, as `recoverKey` does. Nothing here repeats the signing or the reduction.
 */
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { createNonceGenerator } from '../crypto/biased-nonce';
import { sign } from '../crypto/ecdsa';
import { bigIntToBytes, bytesToBigInt, bytesToHex, randomScalar } from '../crypto/modular';
import { secp256k1Curve } from '../curves/secp256k1';
import { lllReduce } from '../lattice/lll';
import type { LeakConfig, NonceGenerator, SignatureRecord } from '../types';

/** The two exercises: the leaky signer of the walkthrough, and the Defender control. */
export type Signer = 'leaky-signer' | 'rfc6979-signer';

/** Known top bits of every nonce of the leaky signer. They are all 0. The page's leak control goes up to 32. */
export const LEAKED_BITS = 32;
/** `oracle.sign()` gives at most this many signatures in one game. */
export const SIGN_LIMIT = 12;
/** A win needs the key from at most this many signatures. */
export const WIN_SIGNATURES = 9;
/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** `oracle.reduce()` is free up to this many calls. */
export const REDUCE_LIMIT = 3;
/** `oracle.check()` is free up to this many calls. */
export const CHECK_LIMIT = 64;
/** The smallest and the largest basis that `oracle.reduce` takes: a lattice for every signature fits. */
export const MIN_ROWS = 2;
export const MAX_ROWS = SIGN_LIMIT + 2;
/** Digits of one number in a basis. Squares of such numbers stay far inside the floating-point range of the lab's LLL. */
export const MAX_DIGITS = 150;
/** The key is returned as this many bytes, most significant byte first. */
export const KEY_BYTES = 32;

const curve = secp256k1Curve;

/** The message of signature number `index` (from 1), as in the page's own analysis runs. */
export const messageFor = (index: number): string => `nonce-lattice sample ${index}`;

/** The lab's leak setting for each exercise. */
export function leakFor(signer: Signer): LeakConfig {
  return signer === 'leaky-signer' ? { mode: 'msb', bits: LEAKED_BITS } : { mode: 'rfc6979', bits: 0 };
}

/** True when `value` is a private key whose public key is `publicKey`. */
export function isKeyFor(value: bigint, publicKey: Uint8Array): boolean {
  if (value <= 0n || value >= curve.order) return false;
  const derived = curve.getPublicKey(bigIntToBytes(value, KEY_BYTES), false);
  return derived.length === publicKey.length && derived.every((byte, index) => byte === publicKey[index]);
}

export interface RecoveryEvaluation {
  /** The 32 bytes are a number from 1 to n - 1. */
  readonly inRange: boolean;
  /** Win condition 1: d·G is the signer's public key. */
  readonly keyMatches: boolean;
  /** Win condition 2: the program asked for at most WIN_SIGNATURES signatures. */
  readonly fewEnough: boolean;
  readonly won: boolean;
  readonly value: bigint;
  readonly signaturesUsed: number;
}

/** State each win condition separately. */
export function evaluateRecovery(key: Uint8Array, publicKey: Uint8Array, signaturesUsed: number): RecoveryEvaluation {
  const value = bytesToBigInt(key);
  const inRange = value > 0n && value < curve.order;
  const keyMatches = inRange && isKeyFor(value, publicKey);
  const fewEnough = signaturesUsed <= WIN_SIGNATURES;
  return { inRange, keyMatches, fewEnough, won: keyMatches && fewEnough, value, signaturesUsed };
}

/** Say what happened in plain words, naming the first thing that went wrong. */
export function explainRecovery(result: RecoveryEvaluation): { readonly title: string; readonly detail: string } {
  const used = result.signaturesUsed;
  const asked = `Your program asked for ${used} ${used === 1 ? 'signature' : 'signatures'}.`;
  if (result.value === 0n) {
    return {
      title: 'No key returned',
      detail: `Your program returned 32 zero bytes, which is the number 0. A private key is a number from 1 to n - 1. ${asked}`,
    };
  }
  if (!result.inRange) {
    return {
      title: 'Not a private key',
      detail: `The 32 bytes are a number that is n or larger. A private key is a number from 1 to n - 1, where n is the "order" in oracle.info(). ${asked}`,
    };
  }
  if (!result.keyMatches) {
    return { title: 'Wrong key', detail: `d·G is not the signer's public key. ${asked}` };
  }
  if (!result.fewEnough) {
    return {
      title: 'Right key, but too many signatures',
      detail: `d·G is the signer's public key, but your program asked for ${used} signatures. A win needs at most ${WIN_SIGNATURES}.`,
    };
  }
  return {
    title: 'Private key recovered',
    detail: `d·G is the signer's public key. Your program asked for ${used} ${used === 1 ? 'signature' : 'signatures'}, and a win allows at most ${WIN_SIGNATURES}.`,
  };
}

const RETURN_SHAPE = 'recover(oracle) must return the private key as 32 bytes, most significant byte first, such as d.to_bytes(32, "big")';

function describe(raw: unknown): string {
  if (typeof raw === 'string') return 'text';
  if (typeof raw === 'number') return 'a number';
  if (typeof raw === 'boolean') return 'True or False';
  if (Array.isArray(raw)) return 'a list';
  return 'a dictionary';
}

/** Check the shape of the answer. A wrong shape ends the game as an error, never as a loss. */
export function readKey(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) {
    if (raw.length !== KEY_BYTES) throw new Error(`${RETURN_SHAPE}, but it returned ${raw.length} bytes.`);
    return raw.slice();
  }
  throw new Error(`${RETURN_SHAPE}, but it returned ${describe(raw)}.`);
}

/** Bareiss elimination: the exact determinant of a square matrix of whole numbers. */
export function determinant(input: readonly (readonly bigint[])[]): bigint {
  const matrix = input.map((row) => [...row]);
  const size = matrix.length;
  let sign = 1n;
  let previous = 1n;
  for (let step = 0; step < size - 1; step += 1) {
    let pivot = step;
    while (pivot < size && matrix[pivot]![step] === 0n) pivot += 1;
    if (pivot === size) return 0n;
    if (pivot !== step) {
      [matrix[step], matrix[pivot]] = [matrix[pivot]!, matrix[step]!];
      sign = -sign;
    }
    const top = matrix[step]!;
    for (let r = step + 1; r < size; r += 1) {
      const row = matrix[r]!;
      for (let c = step + 1; c < size; c += 1) {
        row[c] = (row[c]! * top[step]! - row[step]! * top[c]!) / previous;
      }
    }
    previous = top[step]!;
  }
  return sign * matrix[size - 1]![size - 1]!;
}

const DECIMAL = /^-?[0-9]+$/;
const BASIS_EXAMPLE = 'such as [["7", "0"], ["3", "1"]]';

/** Check a basis for oracle.reduce. Every refusal ends the game as an error. */
export function readBasis(raw: unknown): bigint[][] {
  if (!Array.isArray(raw)) {
    throw new Error(`oracle.reduce takes one list of rows. Each row is a list of whole numbers written as text, ${BASIS_EXAMPLE}.`);
  }
  if (raw.length < MIN_ROWS || raw.length > MAX_ROWS) {
    throw new Error(`oracle.reduce takes from ${MIN_ROWS} to ${MAX_ROWS} rows, but your basis has ${raw.length}.`);
  }
  const rows = raw.map((row: unknown, r) => {
    if (!Array.isArray(row)) throw new Error(`Row ${r + 1} of your basis is not a list.`);
    if (row.length !== raw.length) {
      throw new Error(`The basis must be square: ${raw.length} rows of ${raw.length} numbers each. Row ${r + 1} has ${row.length} numbers.`);
    }
    return row.map((value: unknown, c) => {
      if (typeof value !== 'string' || !DECIMAL.test(value)) {
        throw new Error(`Row ${r + 1}, number ${c + 1} of your basis is not a whole number written as text, such as "-42". Write str(x) for every number.`);
      }
      const digits = value.replace(/^-/, '').length;
      if (digits > MAX_DIGITS) {
        throw new Error(`Row ${r + 1}, number ${c + 1} of your basis has ${digits} digits. oracle.reduce takes at most ${MAX_DIGITS} digits for one number.`);
      }
      return BigInt(value);
    });
  });
  if (determinant(rows) === 0n) {
    throw new Error('The rows of your basis are not linearly independent: one row is a combination of the others, so they do not form a basis.');
  }
  return rows;
}

/** oracle.reduce: this lab's LLL with δ = 3/4, as in the "Reduce" step. */
export function reduceBasis(rows: bigint[][]): string[][] {
  try {
    return lllReduce(rows).basis.map((row) => row.map((value) => value.toString()));
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const cap = /after (\d+) iterations/.exec(message);
    if (cap) throw new Error(`oracle.reduce stopped: this lab's LLL did not finish within ${cap[1]} steps.`);
    throw error;
  }
}

/** `oracle.info()` and `oracle.sign()` arrive as an empty list. */
const isEmpty = (argument: unknown): boolean => Array.isArray(argument) && argument.length === 0;

function readCandidate(raw: unknown): bigint {
  if (!(raw instanceof Uint8Array) || raw.length !== KEY_BYTES) {
    throw new Error('oracle.check takes one key as 32 bytes, most significant byte first, such as d.to_bytes(32, "big").');
  }
  return bytesToBigInt(raw);
}

export interface HnpChallengeOptions {
  /** A fixed private key for tests. Real games always draw a new one. */
  readonly privateKey?: bigint;
  /** Fixed nonces for tests, one for each signature. Real games always draw new ones. */
  readonly nonces?: readonly bigint[];
}

function fixedNonces(nonces: readonly bigint[], leak: LeakConfig): NonceGenerator {
  return (_digest, sampleIndex) => {
    const k = nonces[sampleIndex];
    if (k === undefined) throw new Error('The test supplied too few nonces.');
    return { k, knownLeak: leak.mode === 'msb' ? { kind: 'msb', bits: leak.bits, value: 0n } : null, leakedLabel: 'fixed test nonce' };
  };
}

/** One fresh game for the browser Challenge. */
export function createHnpChallenge(signer: Signer, options: HnpChallengeOptions = {}): StudentGame<Uint8Array> {
  const leak = leakFor(signer);
  const privateKey = options.privateKey ?? randomScalar(curve);
  const generator = options.nonces ? fixedNonces(options.nonces, leak) : createNonceGenerator(leak, curve, privateKey);
  const publicKey = curve.getPublicKey(bigIntToBytes(privateKey, KEY_BYTES), false);
  const info: WireValue = {
    curve: curve.label,
    order: curve.order.toString(),
    leaked_bits: leak.bits,
    public_key: publicKey.slice(),
  };
  const signatures: SignatureRecord[] = [];
  let infoCalls = 0;
  let reduceCalls = 0;
  let checkCalls = 0;

  return createBudgetedGame<Uint8Array>({
    budget: SIGN_LIMIT,
    // Each public method keeps its own limit below. The failing call is at most call number 76.
    publicLimit: INFO_LIMIT + REDUCE_LIMIT + CHECK_LIMIT + 1,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          infoCalls += 1;
          if (infoCalls > INFO_LIMIT) throw new Error(`This game allows at most ${INFO_LIMIT} calls to oracle.info().`);
          if (!isEmpty(argument)) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
      sign: {
        counted: true,
        run(argument: unknown): WireValue {
          if (!isEmpty(argument)) throw new Error('Call oracle.sign() with nothing between the parentheses. It signs the next message of the list.');
          const index = signatures.length;
          const record = sign(privateKey, messageFor(index + 1), curve, leak, index, generator);
          signatures.push(record);
          return { h: record.h.toString(), r: record.r.toString(), s: record.s.toString() };
        },
      },
      reduce: {
        counted: false,
        run(argument: unknown): WireValue {
          reduceCalls += 1;
          if (reduceCalls > REDUCE_LIMIT) throw new Error(`This game allows at most ${REDUCE_LIMIT} calls to oracle.reduce().`);
          return reduceBasis(readBasis(argument));
        },
      },
      check: {
        counted: false,
        run(argument: unknown): WireValue {
          checkCalls += 1;
          if (checkCalls > CHECK_LIMIT) throw new Error(`This game allows at most ${CHECK_LIMIT} calls to oracle.check().`);
          return isKeyFor(readCandidate(argument), publicKey);
        },
      },
    },
    parseResult: readKey,
    judge(key: Uint8Array): KitJudgement {
      const result = evaluateRecovery(key, publicKey, signatures.length);
      return {
        won: result.won,
        ...explainRecovery(result),
        record: {
          exercise: signer,
          leaked_bits: leak.bits,
          signatures_used: signatures.length,
          signatures_allowed_for_a_win: WIN_SIGNATURES,
          returned_key: bytesToHex(key),
          public_key: bytesToHex(publicKey),
          key_in_range: result.inRange,
          key_matches_public_key: result.keyMatches,
          few_enough_signatures: result.fewEnough,
          reduce_calls: reduceCalls,
          check_calls: checkCalls,
        },
      };
    },
  });
}
