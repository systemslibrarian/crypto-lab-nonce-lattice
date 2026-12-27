import { addNativeKitNotice } from './native-kit-notice';
import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import leakySolution from '../python/solutions/leaky_signer.py?raw';
import rfcSolution from '../python/solutions/rfc6979_signer.py?raw';
import leakyStarter from '../python/starters/leaky_signer.py?raw';
import rfcStarter from '../python/starters/rfc6979_signer.py?raw';
import {
  CHECK_LIMIT,
  INFO_LIMIT,
  LEAKED_BITS,
  MAX_DIGITS,
  MAX_ROWS,
  MIN_ROWS,
  REDUCE_LIMIT,
  SIGN_LIMIT,
  WIN_SIGNATURES,
  createHnpChallenge,
} from './challenge/hnp-key-recovery';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(32); }';

const UNKNOWN_BITS = 256 - LEAKED_BITS;

const INPUT_HINT =
  'Return the private key d as 32 bytes, most significant byte first: d.to_bytes(32, "big").';

const API_HINT = `def recover(oracle) -> bytes. oracle.info() returns a dictionary with "curve", "order" (n, as decimal text), "leaked_bits" and "public_key" (65 bytes). oracle.sign() returns the next signature as a dictionary with "h", "r" and "s", each as decimal text. oracle.reduce(rows) takes a square basis of ${MIN_ROWS} to ${MAX_ROWS} rows, with every number written as text, and returns the rows after this lab's LLL, again as text. oracle.check(key) returns True when the 32 bytes are the signer's private key.`;

const BUDGET = `oracle.sign() gives at most ${SIGN_LIMIT} signatures in one game, and a win needs at most ${WIN_SIGNATURES}. oracle.reduce() is free up to ${REDUCE_LIMIT} times, for linearly independent rows with numbers of at most ${MAX_DIGITS} digits. oracle.check() is free up to ${CHECK_LIMIT} times, and oracle.info() up to ${INFO_LIMIT} times. You get one answer per game.`;

const NOTES = [
  'Every signature satisfies s = k⁻¹(h + r·d) mod n. Here h is the SHA-256 hash of the message as a number below n, r and s are the signature, and k is the nonce.',
  'Numbers arrive as decimal text: write int(...) to use them. oracle.reduce wants every number of the basis as text: write str(x) for each one.',
  'oracle.reduce runs the same LLL as the “Reduce” step above, with δ = 3/4. It returns a basis of the same lattice, with shorter rows when it can find them.',
];

const SUCCESS = `Success is the share of fresh games you won. A game counts as won only when the 32 bytes are the private key, so that d·G is the signer’s public key, and your program asked for at most ${WIN_SIGNATURES} signatures. There are about 2^256 possible keys. A program that only guesses can test ${CHECK_LIMIT} of them with oracle.check(), so it wins about 1 game in 2^250. The result is about this lab’s toy signer, which leaks nonce bits on purpose.`;

const NGUYEN_SHPARLINSKI = {
  href: 'https://doi.org/10.1023/A:1025436905711',
  label: 'Nguyen and Shparlinski (2003): The Insecurity of the Elliptic Curve Digital Signature Algorithm with Partially Known Nonces',
};
const RFC_6979_BIAS = {
  href: 'https://doi.org/10.17487/RFC6979',
  label: 'RFC 6979, section 1: even slight biases in the nonce “may be turned into attacks”',
};
const RFC_6979_NONCE = {
  href: 'https://doi.org/10.17487/RFC6979',
  label: 'RFC 6979, section 3.2: how k is made, and section 4: why side channels still matter',
};

export const leakySigner: StudentExercise<Uint8Array> = {
  id: 'nonce-leaky-signer',
  label: 'Recover the key from nonces with 32 known bits',
  description:
    'The signer of the walkthrough, in the “MSB leak” mode with a leak size of 32 bits. Every nonce has 32 top bits that are 0. Build the Hidden Number Problem lattice yourself and find how many signatures it needs.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: SUCCESS },
  card: {
    construction: `The lab’s own ECDSA signer on secp256k1, in the “MSB leak” mode with a leak size of ${LEAKED_BITS} bits. Every nonce k is a new random number below 2^${UNKNOWN_BITS}, so its top ${LEAKED_BITS} bits are 0. The private key d is a new random number from 1 to n − 1, where the order n has 256 bits.`,
    game: `You receive the public key and ask for signatures. Each one gives an equation with two unknowns: d and the nonce k of that signature. Build a lattice that contains a short vector with d in it, let oracle.reduce shorten the basis, and read d from a row. Return d as 32 bytes. You win when d·G is the public key and you asked for at most ${WIN_SIGNATURES} signatures.`,
    budget: BUDGET,
    predict: `Before you run anything: d has 256 unknown bits, and each signature tells you ${LEAKED_BITS} bits about its nonce. What is the smallest number of signatures that can fix d? Then predict how often the attack works with one signature fewer.`,
    notes: NOTES,
    links: [NGUYEN_SHPARLINSKI, RFC_6979_BIAS],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: leakyStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: leakySolution,
    title: 'Weight the nonce columns, then read d from a short row',
    prediction: 'Every fresh game is won with 9 signatures: 100% success. With 8 signatures about 4 games in 10 are won, and with 7 none.',
    explanation:
      `Each signature gives k = u + t·d mod n, with t = r·s⁻¹ and u = h·s⁻¹ that the program can compute. The program centers each nonce, so that the unknown part lies between −2^${UNKNOWN_BITS - 1} and 2^${UNKNOWN_BITS - 1}. Then it builds rows such that one combination of them is the vector (2^${LEAKED_BITS}·(k − center) for every signature, d, n). The weight 2^${LEAKED_BITS} makes every coordinate of this vector at most about as large as n. With 9 signatures the lattice has 11 dimensions, and this vector is about 4 times shorter than the shortest vector that a random lattice with the same dimension and determinant is expected to have. So LLL finds it, and d stands next to the last number, n. With 8 signatures the vector is no longer clearly shorter than the other vectors, and the attack works in some games only. With 7 signatures about 2^32 other keys fit all the nonces, and LLL returns one of them. oracle.check tells the right key from the wrong ones.`,
  },
  createGame: () => createHnpChallenge('leaky-signer'),
};

export const rfc6979Signer: StudentExercise<Uint8Array> = {
  id: 'nonce-rfc6979-signer',
  label: 'Try it against RFC 6979 nonces (the Defender)',
  description:
    'The same game, but the signer makes its nonces with RFC 6979, as in the Defender preset. Run your program from the first exercise again. This is a control experiment: even a correct program does not win here, and you find out why.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: {
    kind: 'recovery',
    explanation: `Success is the share of fresh games you won, with the same two conditions as in the first exercise. A correct program wins no game here. The result is about this lab’s signer, which here leaks no nonce bits.`,
  },
  card: {
    construction:
      'The same signer now uses the RFC 6979 HMAC-based generator, seeded with the encoded private key and processed message hash. The model supplies no nonce bits, so oracle.info() reports leaked_bits as 0. Deterministic signing still needs side-channel defenses.',
    game: `The same oracle and the same rules. Run your program from the first exercise. If it reads leaked_bits from oracle.info(), it builds the lattice for 0 known bits.`,
    budget: BUDGET,
    predict: 'Before you run anything, decide how often your program wins now, and why more signatures cannot help.',
    notes: NOTES,
    links: [RFC_6979_NONCE],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: rfcStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: rfcSolution,
    title: 'The same program finds no key',
    prediction: 'No game is won: 0% success.',
    explanation:
      'The program is the one from the first exercise. With 0 known bits its weight is 2^0 = 1, and the nonce coordinates of the vector with d are about as large as n. Then that vector is not shorter than the other vectors of the lattice, so LLL has no reason to find it, and no row holds the key. More signatures do not help: every signature adds an unknown nonce of 256 bits and tells nothing about d. RFC 6979 makes k from the private key and the message with HMAC, so no bit of k is known. Section 4 of RFC 6979 still says that implementations should defend against side channels, such as the time that signing takes. A leak of that kind can give away bits of k again.',
  },
  createGame: () => createHnpChallenge('rfc6979-signer'),
};

export function mountNonceLatticeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [leakySigner, rfc6979Signer],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: `Recover a signer’s private key from signatures whose nonces have ${LEAKED_BITS} known bits, with as few signatures as possible.`,
    intro:
      'The walkthrough above builds the Hidden Number Problem lattice and reduces it for you. Now you build that lattice yourself in Python. Your program asks a leaky signer for signatures, builds the lattice, lets the lab’s LLL shorten its basis and reads the private key out of a short row. You also measure how many signatures the attack needs.',
    rules:
      `Every game makes a new private key, and every signature uses a new nonce. You win a game when the 32 bytes that you return are the private key, so that d·G is the signer’s public key, and your program asked for at most ${WIN_SIGNATURES} signatures. An exception, a wrong return type, a broken limit or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key. Your Python runs inside this page, and the signer and the LLL run in the page outside your program. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows each call that your program made in the last game and what came back. The private key and the nonces stay hidden.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        `Count the unknown bits of the private key and the bits that one signature tells you. Write down the smallest number of signatures that can fix the key.`,
        'Run the worked program with 9, 8 and 7 signatures, 20 games each. Compare the success rates with your number.',
        `With 7 signatures, print the candidate from the reduced basis and test it: is k = s⁻¹(h + r·d) mod n below 2^${UNKNOWN_BITS} for all 7 signatures? Explain how a wrong key can fit every signature.`,
        `Remove the weight 2^${LEAKED_BITS} from the nonce columns and run again. Explain the result with the sizes of the coordinates.`,
        'Run your program in the second exercise. Say what RFC 6979 changes, and what it does not protect against.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises and your answers to steps 1, 3 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'nonce-lattice-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'nonce-lattice-challenge.json',
    onMount: (mounted) => {
      addNativeKitNotice(mounted);
      // The worked program prints the time of the reduction. The shared panel gives the box with the
      // printed text the same name as the section around it, so the box gets a name of its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
