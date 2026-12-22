/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/hnp-key-recovery.ts';
export const testFile = 'tests/hnp-key-recovery.test.ts';

const contract = 'pins the limits and what info() discloses';
const fixture = 'reproduces the OpenSSL-checked signatures, the exact LLL and RFC 6979 A.2.5';
const newGame = 'draws a new key for every game and a new 224-bit nonce for every signature';
const conditions = 'needs the right key and at most 9 signatures, each on its own';
const count = 'counts every signature that the program asked for';
const explain = 'names the first thing that went wrong in plain words';
const errors = 'stops the game on a wrong return type, a wrong argument or too many calls';
const basis = 'refuses a basis that is not a square list of whole numbers as text';
const record = 'records the conditions with the result';

export const mutations = [
  // The win conditions, each removed or loosened on its own.
  { name: 'a wrong key counts as the key', owner: conditions,
    before: 'const keyMatches = inRange && isKeyFor(value, publicKey);',
    after: 'const keyMatches = inRange;' },
  { name: 'any number of signatures is few enough', owner: conditions,
    before: 'const fewEnough = signaturesUsed <= WIN_SIGNATURES;',
    after: 'const fewEnough = true;' },
  { name: 'the signature limit is off by one', owner: conditions,
    before: 'const fewEnough = signaturesUsed <= WIN_SIGNATURES;',
    after: 'const fewEnough = signaturesUsed < WIN_SIGNATURES;' },
  { name: 'the key is dropped from the win', owner: conditions,
    before: 'won: keyMatches && fewEnough, value, signaturesUsed',
    after: 'won: fewEnough, value, signaturesUsed' },
  { name: 'the signature count is dropped from the win', owner: conditions,
    before: 'won: keyMatches && fewEnough, value, signaturesUsed',
    after: 'won: keyMatches, value, signaturesUsed' },
  { name: 'numbers of n and more count as keys', owner: conditions,
    before: 'const inRange = value > 0n && value < curve.order;',
    after: 'const inRange = value > 0n;' },
  { name: 'oracle.check accepts the key plus n', owner: conditions,
    before: 'if (value <= 0n || value >= curve.order) return false;',
    after: 'if (value <= 0n) return false;\n  value %= curve.order;' },
  { name: 'oracle.check says yes to every number', owner: conditions,
    before: 'return isKeyFor(readCandidate(argument), publicKey);',
    after: 'return readCandidate(argument) > 0n;' },
  { name: 'the judge counts at most 9 signatures', owner: count,
    before: 'const result = evaluateRecovery(key, publicKey, signatures.length);',
    after: 'const result = evaluateRecovery(key, publicKey, Math.min(signatures.length, WIN_SIGNATURES));' },

  // The limits on the card.
  { name: 'more signatures than the card says', owner: contract,
    before: 'export const SIGN_LIMIT = 12;', after: 'export const SIGN_LIMIT = 13;' },
  { name: 'the signature budget is not enforced', owner: errors,
    before: 'budget: SIGN_LIMIT,', after: 'budget: SIGN_LIMIT + 1,' },
  { name: 'a win allows 10 signatures', owner: contract,
    before: 'export const WIN_SIGNATURES = 9;', after: 'export const WIN_SIGNATURES = 10;' },
  { name: 'more free info() calls than the card says', owner: contract,
    before: 'export const INFO_LIMIT = 8;', after: 'export const INFO_LIMIT = 9;' },
  { name: 'the info() limit is not enforced', owner: errors,
    before: 'if (infoCalls > INFO_LIMIT) throw', after: 'if (infoCalls > INFO_LIMIT + 1) throw' },
  { name: 'more reduce() calls than the card says', owner: contract,
    before: 'export const REDUCE_LIMIT = 3;', after: 'export const REDUCE_LIMIT = 4;' },
  { name: 'the reduce() limit is not enforced', owner: errors,
    before: 'if (reduceCalls > REDUCE_LIMIT) throw', after: 'if (reduceCalls > REDUCE_LIMIT + 1) throw' },
  { name: 'more check() calls than the card says', owner: contract,
    before: 'export const CHECK_LIMIT = 64;', after: 'export const CHECK_LIMIT = 65;' },
  { name: 'the check() limit is not enforced', owner: errors,
    before: 'if (checkCalls > CHECK_LIMIT) throw', after: 'if (checkCalls > CHECK_LIMIT + 1) throw' },
  { name: 'a larger basis than the card says', owner: contract,
    before: 'export const MAX_ROWS = SIGN_LIMIT + 2;', after: 'export const MAX_ROWS = SIGN_LIMIT + 3;' },
  { name: 'a smaller basis than the card says', owner: contract,
    before: 'export const MIN_ROWS = 2;', after: 'export const MIN_ROWS = 1;' },
  { name: 'longer numbers than the card says', owner: contract,
    before: 'export const MAX_DIGITS = 150;', after: 'export const MAX_DIGITS = 151;' },

  // The rules for a basis and for the answer.
  { name: 'a basis of one row is reduced', owner: basis,
    before: 'if (raw.length < MIN_ROWS || raw.length > MAX_ROWS) {', after: 'if (raw.length > MAX_ROWS) {' },
  { name: 'a basis of 15 rows is reduced', owner: basis,
    before: 'if (raw.length < MIN_ROWS || raw.length > MAX_ROWS) {', after: 'if (raw.length < MIN_ROWS) {' },
  { name: 'rows longer than the basis are accepted', owner: basis,
    before: 'if (row.length !== raw.length) {', after: 'if (row.length < raw.length) {' },
  { name: 'numbers that are not text are accepted', owner: basis,
    before: "if (typeof value !== 'string' || !DECIMAL.test(value)) {",
    after: "if (typeof value === 'number') return BigInt(value);\n      if (typeof value !== 'string' || !DECIMAL.test(value)) {" },
  { name: 'a plus sign is accepted', owner: basis,
    before: 'const DECIMAL = /^-?[0-9]+$/;', after: 'const DECIMAL = /^[-+]?[0-9]+$/;' },
  { name: 'text around a number is accepted', owner: basis,
    before: 'const DECIMAL = /^-?[0-9]+$/;', after: 'const DECIMAL = /-?[0-9]+/;' },
  { name: 'the minus sign counts as a digit', owner: basis,
    before: "const digits = value.replace(/^-/, '').length;", after: 'const digits = value.length;' },
  { name: 'the digit limit is not enforced', owner: basis,
    before: 'if (digits > MAX_DIGITS) {', after: 'if (digits > MAX_DIGITS + 1) {' },
  { name: 'dependent rows are reduced anyway', owner: basis,
    before: 'if (determinant(rows) === 0n) {', after: 'if (false) {' },
  { name: 'an answer of 31 bytes is accepted', owner: errors,
    before: 'if (raw.length !== KEY_BYTES) throw new Error(`${RETURN_SHAPE}',
    after: 'if (raw.length > KEY_BYTES) throw new Error(`${RETURN_SHAPE}' },
  { name: 'a list of numbers is read as bytes', owner: errors,
    before: 'if (raw instanceof Uint8Array) {', after: 'if (raw instanceof Uint8Array || Array.isArray(raw)) {' },
  { name: 'oracle.check takes keys of another length', owner: errors,
    before: 'if (!(raw instanceof Uint8Array) || raw.length !== KEY_BYTES) {', after: 'if (!(raw instanceof Uint8Array)) {' },
  { name: 'info() accepts an argument', owner: errors,
    before: "if (!isEmpty(argument)) throw new Error('Call oracle.info()", after: "if (false) throw new Error('Call oracle.info()" },
  { name: 'sign() accepts an argument', owner: errors,
    before: "if (!isEmpty(argument)) throw new Error('Call oracle.sign()", after: "if (false) throw new Error('Call oracle.sign()" },
  { name: 'None counts as no argument', owner: errors,
    before: 'const isEmpty = (argument: unknown): boolean => Array.isArray(argument) && argument.length === 0;',
    after: 'const isEmpty = (argument: unknown): boolean => argument === null || (Array.isArray(argument) && argument.length === 0);' },

  // What is new in every game.
  { name: 'every game has the same key', owner: newGame,
    before: 'const privateKey = options.privateKey ?? randomScalar(curve);',
    after: 'const privateKey = options.privateKey ?? 0x5eedn;' },
  { name: 'the nonces leak fewer bits than the card says', owner: newGame,
    before: "? { mode: 'msb', bits: LEAKED_BITS }", after: "? { mode: 'msb', bits: LEAKED_BITS - 8 }" },
  { name: 'every signature uses the same nonce', owner: newGame,
    before: ': createNonceGenerator(leak, curve, privateKey);',
    after: ": createNonceGenerator({ mode: 'fixed-constant', bits: 0 }, curve, privateKey);" },
  { name: 'the RFC 6979 signer leaks bits', owner: newGame,
    before: ": { mode: 'rfc6979', bits: 0 };", after: ": { mode: 'msb', bits: LEAKED_BITS };" },

  // What info() and sign() disclose.
  { name: 'info() gives another order', owner: contract,
    before: 'order: curve.order.toString(),', after: 'order: (curve.order - 1n).toString(),' },
  { name: 'info() always says 32 leaked bits', owner: contract,
    before: '    leaked_bits: leak.bits,\n    public_key', after: '    leaked_bits: LEAKED_BITS,\n    public_key' },
  { name: 'info() gives a shorter public key', owner: contract,
    before: 'public_key: publicKey.slice(),', after: 'public_key: publicKey.slice(1),' },
  { name: 'info() names another curve', owner: contract,
    before: 'curve: curve.label,', after: "curve: 'P-256'," },
  { name: 'the signer signs other messages', owner: fixture,
    before: 'sign(privateKey, messageFor(index + 1), curve, leak, index, generator)',
    after: 'sign(privateKey, messageFor(index), curve, leak, index, generator)' },
  { name: 'every signature signs the same message', owner: newGame,
    before: 'sign(privateKey, messageFor(index + 1), curve, leak, index, generator)',
    after: 'sign(privateKey, messageFor(1), curve, leak, index, generator)' },
  { name: 'sign() swaps r and s', owner: fixture,
    before: 'r: record.r.toString(), s: record.s.toString()', after: 'r: record.s.toString(), s: record.r.toString()' },
  { name: 'reduce() returns the basis unreduced', owner: fixture,
    before: 'return lllReduce(rows).basis.map(', after: 'return rows.map((row) => row).map(' },
  { name: 'reduce() uses another delta', owner: fixture,
    before: 'return lllReduce(rows).basis.map(', after: 'return lllReduce(rows, { numerator: 99n, denominator: 100n }).basis.map(' },

  // The words after a game.
  { name: 'zero is explained as another number', owner: explain,
    before: 'if (result.value === 0n) {', after: 'if (result.value === 1n) {' },
  { name: 'a number of n or more is explained as a wrong key', owner: explain,
    before: 'if (!result.inRange) {', after: 'if (false) {' },
  { name: 'a wrong key is explained as the right key', owner: explain,
    before: 'if (!result.keyMatches) {', after: 'if (false) {' },
  { name: 'too many signatures is explained as a win', owner: explain,
    before: 'if (!result.fewEnough) {', after: 'if (false) {' },
  { name: 'the record counts the wrong calls', owner: record,
    before: 'check_calls: checkCalls,', after: 'check_calls: reduceCalls,' },
];
