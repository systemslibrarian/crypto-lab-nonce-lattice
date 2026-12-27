# crypto-lab-nonce-lattice

## What It Is

A browser-based educational demo of ECDSA nonce leakage and lattice-based key recovery. Shows how partial nonce leakage or reuse can be exploited using the Hidden Number Problem and LLL/Babai lattice reduction. For classroom and self-study use only.

It is built for progressive disclosure. A newcomer meets the one governing equation first, then follows a **guided four-step walkthrough** (Sign → Build HNP → Reduce → Extract) that gates the deep panels behind step tabs mirroring the attack pipeline, so the hard lattice matrices come only after the intuition. Along the way: a live feasibility gauge that compares this demo's small signature budget with the asymptotic Nguyen–Shparlinski result of about `√(log₂ n)` known consecutive nonce bits under that paper's assumptions, a worked row-construction that turns one real signature into one lattice row, a **2-D geometric projection** where you watch the skewed starting basis snap into short, near-orthogonal reduced vectors with the key-carrying vector highlighted, a byte-for-byte key-recovery grid, and — for the nonce-reuse case — a fully worked two-signature derivation with the real numbers. The Lattice View still surfaces the single conceptual leap for deeper readers by outlining the winning short vector and showing that its secret coordinate divided by the scaling bound *is* the private key (`secretCoordinate / B mod n = d`). Historical case studies and the timeline sit behind a collapsed History section at the end. In the **Challenge**, students build the hidden-number lattice themselves in Python, recover the key from a leaky signer, and measure how many signatures the attack needs.

## Exhibits

1. **The one equation** — the always-visible ECDSA congruence `s = k⁻¹(h + r·d) mod n` recast as `r·d − s·k + h ≡ 0 (mod n)`, the on-ramp the whole attack turns on.
2. **Configuration + presets** — pick curve, leak mode (MSB / LSB / fixed-prefix / reused-nonce / RFC 6979), leak size, and signature count; one-click scenario presets. The reuse, fully constant prefix and RFC 6979 modes show the curves for reference and have no current bit-leakage marker or verdict.
3. **Feasibility gauge** — plots your live config against a simple `bits × signatures = curve bits` guide and this demo's hand-calibrated numerical boundary. The first line is a starting heuristic, not an impossibility theorem; the caption distinguishes both model curves from the asymptotic Nguyen–Shparlinski result.
4. **Measured boundary** — the two curves above are a model, so **Measure this column** goes and checks them. For the current signature count it runs three complete end-to-end attacks (fresh key, fresh signatures, real LLL, byte-for-byte validation) at each of six leak sizes around the bit-count guide, prints the observed recovery rate per rung, and states where the measurement and the drawn curve disagree. Measured columns accumulate as dots over the modelled curves. Where it cannot honestly measure — a leak mode with no bits axis, a signature count too slow to sweep in a tab, or a centered ladder that lies past the 32-bit control — it declines and gives the reason instead of drawing a boundary it did not run.
5. **Guided walkthrough (Sign → Build HNP → Reduce → Extract)** — step tabs that reveal the deep panels in the pipeline's order.
6. **Signature log** — the captured `r, s, h`, digests, and leaked-nonce metadata that feed the attack.
7. **Row construction** — one real signature becoming one lattice row, with the modulus rows and the bound/scaling column labeled.
8. **2-D lattice projection** — an animated slice showing the starting basis vectors reduce into short, near-orthogonal ones, with the key-carrying vector highlighted along the `= d·B` axis.
9. **Lattice View + key bridge** — the before/after basis matrices and the equation `secretCoordinate / B mod n = d` reading the key out of the short vector.
10. **Recovery panel** — byte-for-byte comparison of the recovered key against the signer's key, verified against `Q = dG`.
11. **Nonce-reuse derivation** — the two-line PS3-style algebra (`k`, then `d`) with the real numbers, no lattice needed.
12. **History & context** — real-world case studies (PS3, Android, Minerva, TPM-FAIL, OpenSSL 2026), the historical timeline, and related labs.
13. **Challenge** — students write the lattice attack in Python, run it on fresh games in the page, and measure its success rate. It stands after the exhibits, before Further reading.

**Warning:** This is an educational tool. It does not break real-world cryptosystems. See `docs/limitations.md` and `SECURITY.md`.

## When to Use It

- To understand ECDSA nonce leakage attacks.
- To demonstrate lattice-based recovery in a safe, reproducible setting.
- For teaching, labs, and cryptography exercises.
- Use only the locally generated classroom keys. The lesson computes real ECDSA signatures over secp256k1 and P-256, and its bit-leakage presets attach selected nonce bits to the sample data. They perform no measurement of an external signer. A valid signature or an RFC 6979 nonce does not establish resistance to implementation leakage.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-nonce-lattice](https://systemslibrarian.github.io/crypto-lab-nonce-lattice/)**

The demo lets you generate ECDSA signatures with deliberately leaked or biased nonce bits, then assembles the Hidden Number Problem lattice and runs LLL/Babai reduction to recover the private key. Adjust the leaked-bits and signature-count controls and the feasibility gauge marks your configuration against the bit-count guide and this demo's numerical boundary; the measured sweep then runs real attacks to show where recovery actually starts failing. On a successful run the Lattice View outlines the winning short vector and reads the key straight out of it, and a byte grid shows every reconstructed byte of the private key. This makes the relationship between leakage and attack feasibility concrete rather than asserted.

## Challenge: Recover the Key with Your Own Lattice

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-nonce-lattice/#challenge) lets
students write and run Python in the page. It is at advanced level and has two exercises.

| Exercise | The signer makes every nonce k | What happens |
| --- | --- | --- |
| Leaky signer | as a new random number below 2^224: 32 known top bits, all 0 | the lattice attack works with 9 signatures |
| RFC 6979 signer (the Defender) | with RFC 6979: no known bits | a control: the same program wins no game |

Every game makes a new secp256k1 private key with the lab's own key generator, and signs with
the lab's own `sign` and nonce generator. The program `recover(oracle)` receives:

- `oracle.info()`: the curve, its order n, the number of leaked bits and the public key;
- `oracle.sign()`: the next signature `h, r, s`, at most 12 in one game;
- `oracle.reduce(rows)`: this lab's own `lllReduce` (δ = 3/4) on a square basis of 2 to 14 rows,
  with numbers of at most 150 digits, at most 3 times;
- `oracle.check(key)`: whether 32 bytes are the private key, at most 64 times.

It returns the private key as 32 bytes, most significant byte first. A game is won only when
both are true:

1. d·G is the signer's public key, checked with the curve's own `getPublicKey`.
2. The program asked for at most 9 signatures.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval.
Predicted from the lattice sizes and measured with the same LLL: the worked program wins every game
with 9 signatures, about 4 games in 10 with 8, and none with 7, where about 2^32 other keys fit
the nonces. The starter wins no game. Against the RFC 6979 signer the same program wins no game,
because no nonce bit is known. An exception, a wrong return type, a broken limit or a timeout stops
the run as an error and is never counted as a win. The result is about this lab's toy signer,
which leaks nonce bits on purpose.

The rules of the game are in `src/challenge/hnp-key-recovery.ts`. Python runs in the browser with
Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `nonce-lattice-python-kit.zip`, which plays the same games on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md). It has its own ECDSA on secp256k1
and a step-for-step port of the lab's LLL, which returns the same rows as the page.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## What Can Go Wrong

- **Nonce reuse:** signing two different messages with the same nonce k leaks the private key directly through simple algebra — the classic failure behind the 2010 Sony PlayStation 3 code-signing key recovery.
- **Biased or partially known nonces:** a statistical bias changes the distribution of the nonce. An exact bit leak supplies particular bits of an individual nonce. The two observations imply different constraints, and recovery depends on those constraints, sample quality, and the reduction.
- **Weak randomness:** a low-entropy or broken PRNG can make nonces predictable. RFC 6979 derives the nonce without fresh randomness at signing time. With the same key and settings, signing the same message repeats the nonce by design. Implementations still need side-channel defenses.
- **Side-channel leakage:** observations of scalar multiplication can give indirect or noisy information about the nonce. This lesson supplies known bits directly.
- **Insufficient samples:** success depends on the number and quality of signatures, the leak model, the nonce draws, and the reduction. The on-screen `bits × signatures = 256` line is a useful first-order guide, not a hard boundary; the measured sweep shows a probabilistic ramp around it. Because this demo caps the sample count at 32 (browser-speed LLL), it needs much more leakage per signature than the asymptotic Nguyen–Shparlinski ECDSA result, which requires about `√(log₂ n)` known consecutive bits under its stated assumptions and a number of signatures at most linear in `log n`. Practical attacks use their own leakage distributions and sample counts; Minerva, for example, reports 2,100 signatures for its smart-card demonstration.

## Real-World Usage

- **Sony PlayStation 3 (2010):** the console's ECDSA code-signing key was recovered because the same nonce was reused across signatures.
- **Android Bitcoin wallets (2013):** weaknesses in Android's secure-random-number component put affected wallet keys and ECDSA signatures at risk, prompting wallet updates and key rotation.
- **Minerva (2019):** timing side channels leaking the nonce bit-length enabled Hidden Number Problem / lattice key recovery against several ECDSA implementations.
- **TPM-Fail (2019):** nonce timing leakage in TPM firmware allowed ECDSA private-key recovery via lattice methods.
- **OpenSSL advisory (29 September 2026):** [CVE-2026-54872](https://openssl-library.org/news/secadv/20260929.txt) discloses a small signing-time nonce leak in generic EC scalar multiplication, affecting Brainpool and other generic prime curves and SM2 on its generic path. Many timing measurements may enable lattice/HNP key recovery; the advisory does not establish universal practical exploitation. OpenSSL's dedicated P-256, P-384 and P-521 implementations are unaffected by this CVE. This lab uses different implementations and deliberately supplied nonce bits: it does not measure timing or reproduce the OpenSSL vulnerability. Follow the advisory's branch-specific upgrade guidance for affected deployments.
- **Deterministic ECDSA:** [Informational RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html) specifies an HMAC-based derivation using the private key and processed message hash. [NIST FIPS 186-5 §6.3.2 and Appendix A.3.3](https://doi.org/10.6028/NIST.FIPS.186-5) standardize deterministic ECDSA for approved profiles. Both approaches avoid depending on fresh randomness for each signing nonce.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-nonce-lattice
cd crypto-lab-nonce-lattice
npm install
npm run dev
```

## Recovery checks

The analysis strip marks completed steps from the returned evidence. The
RFC 6979 control supplies no nonce bits and skips lattice construction,
reduction, and extraction. The result reports signature verification separately
from the skipped lattice work. Leak size and fixed-prefix controls are inactive
while this mode is selected.
The repeated-nonce scenario uses its own check and skips the lattice steps.

`npm test` runs the seeded MSB-leak transcript through both the app's recovery
path and `verification/solve_hnp.py`, a separate Python HNP lattice solver.
The test compares their recovered scalars with the signing key and public key.
The fixture is generated locally; it is not a published attack-output vector.
The HNP context is [Nguyen and Shparlinski's partial-nonce work](https://www.di.ens.fr/~pnguyen/pub_NgSh02.htm).
The existing [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html) mode is a
negative control with no nonce bits supplied to the attack. This is a property of the
configured experiment, not a guarantee that deterministic signing prevents leakage.
[RFC 6979 §4](https://www.rfc-editor.org/rfc/rfc6979.html#section-4) warns that
determinism can assist some side-channel attacks; implementations still need defenses.

`npm run build` also runs seven executable workflow-policy controls before
TypeScript and the production build. CI exercises the unit/build path on Node
22, 24, and 26, then runs the full Chromium behavior and WCAG gate separately.
Publishing authority is confined to no-checkout jobs, pull requests retain no
Pages bundle, main deployments cannot be cancelled midway, and only gated
patch/minor Dependabot updates may auto-merge.

## Build & Verify

```bash
npm test                          # the Python kit tests, then the unit tests
npm run build                     # reading list, workflow controls, type check and production build
npm run test:a11y                 # browser and accessibility tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **59 unit tests**, 11 of them for the Challenge. They include the published RFC 6979
  appendix A.2.5 signatures on P-256.
- **18 tests for the Python kit**, which has its own separate Python version of the game.
- **42 browser tests**, 14 of them for the Challenge. They run real Python in the page, and the
  accessibility gate also checks the panel after a finished run and after an error.
- **54 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/hnp-key-recovery.json` holds the values that the page and the kit must both
reproduce. The curve and the public key come from the OpenSSL command line, every signature passes
`openssl pkeyutl -verify`, and the reduced bases come from an exact integer LLL. None of them was
made with this lab's code.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 systemslibrarian.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Lattice attack on DSA with partially known nonces.** N. Howgrave-Graham and N. P. Smart. Lattice Attacks on Digital Signature Schemes. Designs, Codes and Cryptography 23(3), 2001. [doi:10.1023/A:1011214926272](https://doi.org/10.1023/A:1011214926272). Studies lattice attacks that recover a DSA private key when part of each signing nonce is known, the attack that this lab and its Challenge carry over to ECDSA.
- **Partially known nonces in ECDSA.** P. Q. Nguyen and I. E. Shparlinski. The Insecurity of the Elliptic Curve Digital Signature Algorithm with Partially Known Nonces. Designs, Codes and Cryptography 30(2), 2003. [doi:10.1023/A:1025436905711](https://doi.org/10.1023/A:1025436905711). Analyzes ECDSA key recovery from known consecutive nonce bits under stated hash and nonce-distribution assumptions; its asymptotic result is the one the feasibility gauge sets beside this lab's small signature budget.
- **Origin of the Hidden Number Problem.** D. Boneh and R. Venkatesan. Hardness of Computing the Most Significant Bits of Secret Keys in Diffie-Hellman and Related Schemes. Advances in Cryptology, CRYPTO '96, Springer, 1996. [doi:10.1007/3-540-68697-5_11](https://doi.org/10.1007/3-540-68697-5_11). Introduces the Hidden Number Problem, in a Diffie-Hellman setting, while asking how hard the most significant bits of a secret key are to compute; the Build HNP step turns signatures with leaked nonce bits into an instance of it.
- **Original LLL lattice-reduction paper.** A. K. Lenstra, H. W. Lenstra Jr. and L. Lovász. Factoring Polynomials with Rational Coefficients. Mathematische Annalen 261(4), 1982. [doi:10.1007/BF01457454](https://doi.org/10.1007/BF01457454). Introduces the basis-reduction algorithm now called LLL, given there to factor polynomials; the lab's lllReduce, which the Challenge calls through oracle.reduce, is an implementation of it with δ = 3/4.
- **Minerva timing attack on ECDSA implementations.** J. Jančár, V. Sedláček, P. Švenda and M. Sýs. Minerva: The curse of ECDSA nonces. IACR Transactions on Cryptographic Hardware and Embedded Systems 2020(4), 2020. [doi:10.46586/tches.v2020.i4.281-308](https://doi.org/10.46586/tches.v2020.i4.281-308). Finds a smart card and five libraries whose ECDSA signing time leaks the bit length of the nonce, then recovers the private key on a 256-bit curve with a lattice attack, from 1,200 signatures of real library data and 2,100 of smart-card data; the Minerva case study in History, where timing takes the place of the bits this lab hands over directly.
- **ECDSA specification.** National Institute of Standards and Technology (US). Digital Signature Standard (DSS). FIPS 186-5, 2023. [doi:10.6028/NIST.FIPS.186-5](https://doi.org/10.6028/NIST.FIPS.186-5). The digital-signature standard for the ECDSA component.
- **Deterministic nonce-generation specification.** T. Pornin. Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA). RFC 6979, RFC Editor, 2013. [doi:10.17487/RFC6979](https://doi.org/10.17487/RFC6979). The published deterministic nonce-generation procedure for DSA and ECDSA.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [ECDSA Forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)
- [LLL Break](https://systemslibrarian.github.io/crypto-lab-lll-break/)
- [LWE Hints](https://systemslibrarian.github.io/crypto-lab-lwe-hints/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [Timing Oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/)

<!-- END GENERATED RELATED DEMOS -->

The page and the Further reading list above share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
