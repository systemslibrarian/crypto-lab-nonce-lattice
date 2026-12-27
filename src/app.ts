import { runAnalysis, type AnalysisBundle, type AnalysisRequest, type AnalysisResponse } from './analysis';
import { DEFAULT_CONFIG, normalizeConfig } from './config';
import { bytesToHex, formatScalar } from './crypto/modular';
import { p256Curve } from './curves/p256';
import { secp256k1Curve } from './curves/secp256k1';
import { renderAttackVsDefensePanel } from './ui/attack-vs-defense-panel';
import { renderBasisView } from './ui/basis-view';
import { renderConfigPanel } from './ui/config-panel';
import { getDiagnostic } from './ui/diagnostics';
import { renderFeasibility, type MeasuredColumn, type SweepView } from './ui/feasibility';
import {
  TRIALS_PER_LEVEL,
  planLadder,
  summarizeSweep,
  type ProbeResult,
  type SweepProgress,
  type SweepRequest,
} from './boundary';
import { renderLatticeView } from './ui/lattice-view';
import { renderRecoveryPanel } from './ui/recovery-panel';
import { renderSignatureLog } from './ui/signature-log';
import { escapeHtml } from './ui/escape';
import type { AppConfigView, CurveContext, FixedPrefixVariant, LeakConfig } from './types';

const curveMap: Record<string, CurveContext> = {
  secp256k1: secp256k1Curve,
  p256: p256Curve,
};

function isCloneSerializationError(message: string): boolean {
  return /could not be cloned|DataCloneError/i.test(message);
}

const STORAGE_CONFIG_KEY = 'nonce-lattice-config';

const presets: Record<string, AppConfigView> = {
  'fast-msb': {
    curve: 'secp256k1',
    leakMode: 'msb',
    leakedBits: 24,
    signatureCount: 12,
    fixedPrefixVariant: 'random-tail',
    fixedPrefixValue: '',
  },
  'fast-lsb': {
    curve: 'secp256k1',
    leakMode: 'lsb',
    leakedBits: 24,
    signatureCount: 12,
    fixedPrefixVariant: 'random-tail',
    fixedPrefixValue: '',
  },
  'p256-prefix': {
    curve: 'p256',
    leakMode: 'fixed-prefix',
    leakedBits: 24,
    signatureCount: 12,
    fixedPrefixVariant: 'random-tail',
    fixedPrefixValue: '',
  },
  ps3: {
    curve: 'secp256k1',
    leakMode: 'fixed-constant',
    leakedBits: 0,
    signatureCount: 2,
    fixedPrefixVariant: 'constant-nonce',
    fixedPrefixValue: '',
  },
  defender: {
    curve: 'secp256k1',
    leakMode: 'rfc6979',
    leakedBits: 0,
    signatureCount: 12,
    fixedPrefixVariant: 'random-tail',
    fixedPrefixValue: '',
  },
};

interface AppState {
  config: AppConfigView;
  analysis: AnalysisBundle | null;
  loading: boolean;
  error: string | null;
  elapsedMs: number;
  /** Which guided-walkthrough step tab is showing (sign | build | reduce | extract). */
  activeStep: string;
  /** Measured-boundary sweep: the ladder being run, its real results so far, and
   *  every column measured earlier in this session. */
  sweep: SweepView;
}

function loadSavedConfig(): AppConfigView {
  try {
    const raw = localStorage.getItem(STORAGE_CONFIG_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<AppConfigView>;
      return normalizeConfig({ ...DEFAULT_CONFIG, ...parsed });
    }
  } catch {
    // ignore
  }
  return DEFAULT_CONFIG;
}

function saveConfig(config: AppConfigView): void {
  try {
    localStorage.setItem(STORAGE_CONFIG_KEY, JSON.stringify(config));
  } catch {
    // ignore
  }
}

function readConfig(form: HTMLFormElement): AppConfigView {
  const formData = new FormData(form);
  const leakMode = String(formData.get('leakMode') ?? 'msb') as LeakConfig['mode'];

  return normalizeConfig({
    curve: String(formData.get('curve') ?? 'secp256k1') as AppConfigView['curve'],
    leakMode,
    leakedBits: Number(formData.get('leakedBits') ?? 0),
    signatureCount: Number(formData.get('signatureCount') ?? 2),
    fixedPrefixVariant: String(formData.get('fixedPrefixVariant') ?? 'random-tail') as FixedPrefixVariant,
    fixedPrefixValue: String(formData.get('fixedPrefixValue') ?? ''),
  });
}

function scenarioDescription(config: AppConfigView): string {
  if (config.leakMode === 'fixed-constant') {
    return 'Sony PS3 history illustrates the separate case of nonce reuse across different messages.';
  }
  if (config.leakMode === 'rfc6979') {
    return 'RFC 6979 derives nonces deterministically. This control supplies no nonce bits. Deterministic signing still needs side-channel defenses.';
  }
  if (config.leakMode === 'fixed-prefix') {
    return 'Fixed prefix mode illustrates a shared nonce prefix. The selected variant determines whether the rest of the nonce varies or the entire nonce repeats.';
  }
  if (config.leakMode === 'msb') {
    return 'Known MSB mode supplies the selected number of high bits for each modeled nonce. These settings alone do not establish an outcome.';
  }
  if (config.leakMode === 'lsb') {
    return 'Known LSB mode supplies the selected number of low bits for each modeled nonce. These settings alone do not establish an outcome.';
  }
  return 'Partial nonce leakage turns each signature into a bounded hidden number instance solved with LLL.';
}

function usesNonceReusePath(config: AppConfigView, analysis: AnalysisBundle | null): boolean {
  return config.leakMode === 'fixed-constant' ||
    (config.leakMode === 'fixed-prefix' && config.fixedPrefixVariant === 'constant-nonce') ||
    analysis?.recovery.trace.mode === 'algebra';
}

function renderPipeline(config: AppConfigView, analysis: AnalysisBundle | null, loading: boolean): string {
  const trace = analysis?.recovery.trace;
  const noLeakage = config.leakMode === 'rfc6979';
  const reuse = usesNonceReusePath(config, analysis);
  const skipsLattice = noLeakage || reuse;
  const steps = [
    { label: 'Key Gen', done: !!analysis, skipped: false },
    { label: 'Sign', done: !!analysis?.verificationPassed, skipped: false },
    { label: 'Build HNP', done: !!trace?.basisBefore, skipped: skipsLattice },
    { label: 'LLL Reduce', done: !!trace?.basisAfter, skipped: skipsLattice },
    { label: reuse ? 'Check nonce reuse' : 'Extract Key', done: !!analysis?.byteMatch, skipped: noLeakage },
  ];

  return `<div class="attack-pipeline" role="group" aria-label="Analysis steps">${steps.map(({ label, done, skipped }, i) => {
    const status = skipped ? 'Skipped' : done ? 'Completed' : loading ? 'Awaiting result' : 'No confirmed result';
    const separator = i < steps.length - 1 ? '<span class="pipeline-arrow" aria-hidden="true">›</span>' : '';
    return `<span class="pipeline-step${done && !skipped ? ' done' : ''}">${label}: ${status}</span>${separator}`;
  }).join('')}</div>`;
}

function renderHowItWorks(config: AppConfigView, analysis: AnalysisBundle | null): string {
  const noLeakageControl = config.leakMode === 'rfc6979';
  const reuse = usesNonceReusePath(config, analysis);
  const leakExplanation =
    config.leakMode === 'msb'
      ? `In this run, the attacker is assumed to know the top ${config.leakedBits} bits of each nonce k. That shrinks each unknown nonce to a bounded error term, which is exactly what the HNP lattice expects.`
      : config.leakMode === 'lsb'
        ? `In this run, the attacker is assumed to know the bottom ${config.leakedBits} bits of each nonce k. The code rescales each signature equation so the unknown part is centered and bounded before lattice construction.`
        : config.leakMode === 'fixed-prefix'
          ? config.fixedPrefixVariant === 'constant-nonce'
            ? 'The fully constant variant reuses the entire nonce. This is a reuse case.'
            : 'The random-tail variant gives each nonce the same high-bit prefix. The tail is sampled afresh.'
          : config.leakMode === 'fixed-constant'
            ? 'This preset reuses the same nonce on different messages. The demo checks recovery by algebra in this mode.'
            : 'RFC 6979 derives the nonce without fresh randomness at signing time. Signing the same message with the same key and settings repeats the nonce by design. Signing still needs side-channel defenses.';

  const statusExplanation = analysis
    ? noLeakageControl
      ? 'Result: this control supplied no nonce bits. The lattice recovery stages were skipped.'
      : analysis.byteMatch
        ? `Result: recovered key candidate verified against Q = dG in ${analysis.elapsedMs} ms.`
        : 'Result: no valid private key candidate matched the public key for this parameter set.'
    : 'Run a preset or submit parameters to generate signatures and see each attack stage populate below.';

  return `
    <section class="panel span-two explain-panel" id="how-it-works">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Walkthrough</p>
          <h2>What this run is doing</h2>
        </div>
      </div>
      <div class="explain-grid">
        <article class="callout">
          <h3>1) ECDSA equation behind every signature</h3>
          <p>Each signature satisfies <code>s = k⁻¹(h + r·d) mod n</code>, where <code>d</code> is the secret key, <code>k</code> is the nonce, <code>h</code> is the message hash scalar, and <code>r,s</code> are public signature values.</p>
          <p>Rearranged, this is a linear congruence: <code>r·d − s·k + h ≡ 0 (mod n)</code>. One signature gives one equation, but both <code>d</code> and <code>k</code> are unknown.</p>
        </article>
        <article class="callout">
          <h3>2) Why leakage changes everything</h3>
          <p>${leakExplanation}</p>
          <p>${noLeakageControl
            ? 'This control supplies no known nonce bits. The bounded constraints shown by the bit-leakage presets require additional information about the nonce.'
            : reuse
              ? 'The reuse scenario checks repeated-nonce evidence without lattice reduction.'
              : 'After centering/scaling, each signature contributes a bounded error term. Stacking those constraints produces a Hidden Number Problem instance.'}</p>
        </article>
        <article class="callout">
          <h3>3) Lattice stage</h3>
          ${noLeakageControl || reuse
            ? '<p>This scenario skips matrix construction and LLL reduction.</p>'
            : '<p>For a lattice run, the app builds a basis matrix from the signature constraints, applies LLL reduction, and checks candidate scalars against the signing public key.</p>'}
        </article>
        <article class="callout">
          <h3>4) Verification stage</h3>
          <p>${statusExplanation}</p>
          <p>The result panels show the available signatures, matrices and diagnostics for the selected scenario.</p>
        </article>
      </div>
    </section>
  `;
}

function renderCaseStudies(): string {
  return `
    <section class="panel span-two">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Historical Case Studies</p>
          <h2>Why defenders should care</h2>
        </div>
      </div>
      <div class="details-stack">
        <details open>
          <summary>PS3 (2010) — Sony firmware nonce reuse</summary>
          <p>PlayStation 3 firmware signatures reused an ECDSA nonce <code>k</code>. Because <code>k</code> is identical across two signatures, their <code>r</code> values match, and two equations collapse immediately: <code>k = (h₁ − h₂)(s₁ − s₂)⁻¹ mod n</code>, then <code>d = (s₁k − h₁)r⁻¹ mod n</code>. fail0verflow demonstrated the signing failure at 27C3 in December 2010. The important lesson is the algebra shown by this lab: nonce reuse, not a weakness in the elliptic curve, exposes the signing key.</p>
        </details>
        <details>
          <summary>Android Bitcoin wallet bug (2013) — broken SecureRandom</summary>
          <p>In August 2013, Bitcoin.org warned that weaknesses in Android's secure-random-number component affected wallets that generated keys or ECDSA nonces on Android. Repeated nonce values leave matching <code>r</code> values in public transactions; once two signatures under one key reuse a nonce, the private key follows from the same two-equation recovery shown here. Wallet maintainers shipped updates and instructed users to rotate affected keys. The incident demonstrates why a signer must not rely on a broken randomness path.</p>
        </details>
        <details>
          <summary>Boneh–Venkatesan / Howgrave-Graham &amp; Smart / Nguyen–Shparlinski (1996–2003) — the lattice framing</summary>
          <p>Boneh and Venkatesan introduced the <em>Hidden Number Problem</em> in a Diffie–Hellman setting. <a href="https://doi.org/10.1023/A:1011214926272">Howgrave-Graham and Smart</a> studied partially known nonces in DSA. <a href="https://doi.org/10.1023/A:1025436905711">Nguyen and Shparlinski</a> analyzed ECDSA under stated hash and nonce-distribution assumptions, with known consecutive nonce bits and a signature count at most linear in the order's bit length. Their result is asymptotic. The gauge models this classroom setup with its specific leakage model, sample budget and reducer.</p>
        </details>
        <details>
          <summary>Minerva (2019) — smart-card timing leak</summary>
          <p><a href="https://doi.org/10.13154/tches.v2020.i4.281-308">Jančár and colleagues</a> found that signing time in the affected smart card and libraries depended on the nonce's bit length. Timing gave indirect, noisy evidence about that length. The paper reports recovery in one smart-card experiment using roughly 2,100 observations. This lab supplies known bits directly, so its gauge does not estimate the measurements needed for Minerva.</p>
        </details>
        <details>
          <summary>TPM-FAIL (2019) — Intel fTPM and STMicro leaking nonce bits</summary>
          <p>Moghimi, Sunar, Eisenbarth, and Heninger found secret-dependent ECDSA signing times in Intel's firmware TPM and a certified STMicroelectronics discrete TPM. Their paper reports Intel fTPM key recovery after about 1,300 observations and STMicroelectronics ECDSA key recovery after fewer than 40,000 observations. They also demonstrated a remote StrongSwan attack that recovered a server authentication key from 45,000 timed handshakes. These are device- and attack-specific results, not a claim that every TPM or every network path leaks.</p>
        </details>
        <details data-openssl-case>
          <summary>OpenSSL (29 September 2026) — conditional nonce timing leakage</summary>
          <p><a href="https://openssl-library.org/news/secadv/20260929.txt" target="_blank" rel="noopener noreferrer">OpenSSL's advisory for CVE-2026-54872</a> describes a small nonce timing leak in generic EC scalar multiplication used by Brainpool and other generic prime curves, and SM2 on its generic path. Many timing measurements may enable lattice / Hidden Number Problem key recovery; the advisory does not establish universal practical exploitation. OpenSSL's dedicated P-256, P-384 and P-521 implementations are unaffected by this CVE.</p>
          <p>This lab uses different implementations and deliberately supplied nonce bits. It does not measure timing or reproduce the OpenSSL vulnerability. The case illustrates how a real implementation leak can supply information to an HNP attack, rather than a break of elliptic-curve mathematics. Affected deployments should follow the advisory's branch-specific upgrade guidance.</p>
        </details>
      </div>
    </section>
  `;
}

function renderTimeline(): string {
  const entries = [
    ['1996', 'Boneh and Venkatesan introduce the Hidden Number Problem.'],
    ['2001', 'Howgrave-Graham and Smart study partial nonce knowledge in DSA.'],
    ['2003', 'Nguyen and Shparlinski analyze partial nonce knowledge in ECDSA.'],
    ['2010', 'Sony PS3 reveals catastrophic nonce reuse.'],
    ['2013', 'Android SecureRandom failures drain Bitcoin wallets.'],
    ['2019–2020', 'Minerva documents timing leakage related to nonce bit length.'],
    ['2019', 'TPM-FAIL lands against vendor TPM stacks.'],
    ['2024', 'KyberSlash shows why implementation leaks still matter in PQC. Quantum computers exist today. Fault tolerance controls errors. Q-Day also requires the scale and speed to break real public-key systems. This leak required no quantum computer.'],
    ['2026', 'OpenSSL discloses conditional EC nonce timing leakage.'],
  ];

  return `
    <section class="panel span-two">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Premium Timeline</p>
          <h2>Historical arc</h2>
        </div>
      </div>
      <div class="timeline">
        ${entries
          .map(([year, text]) => `<article class="timeline-item"><span>${year}</span><p>${text}</p></article>`)
          .join('')}
      </div>
    </section>
  `;
}

function renderCrossReferences(): string {
  const cards = [
    ['crypto-lab-ecdsa-forge', 'https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/', 'Base ECDSA signing and verification primitives.'],
    ['crypto-lab-lll-break', 'https://systemslibrarian.github.io/crypto-lab-lll-break/', 'LLL reduction isolated from the crypto attack path.'],
    ['crypto-lab-timing-oracle', 'https://systemslibrarian.github.io/crypto-lab-timing-oracle/', 'Side-channel primitives that leak nonce information.'],
    ['crypto-lab-kyberslash', 'https://systemslibrarian.github.io/crypto-lab-kyberslash/', 'The post-quantum timing analogue for ML-KEM.'],
  ];
  return `
    <section class="panel span-two">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Portfolio Links</p>
          <h2>Cross-reference panel</h2>
        </div>
      </div>
      <div class="card-grid">
        ${cards
          .map(([title, url, text]) => {
            return `<a class="link-card" href="${url}" target="_blank" rel="noreferrer"><strong>${title}</strong> <span>${text}</span> <span class="visually-hidden">(opens in a new tab)</span></a>`;
          })
          .join('')}
      </div>
    </section>
  `;
}

function renderAttackWorkflow(config: AppConfigView, analysis: AnalysisBundle | null): string {
  const mode = config.leakMode === 'rfc6979' ? 'defender'
    : usesNonceReusePath(config, analysis) ? 'reuse' : 'lattice';
  const diagnostic = analysis && !analysis.byteMatch
    ? `<p class="workflow-diagnostic" role="status">${getDiagnostic(mode)}</p>`
    : '';
  return `
    <section class="panel span-two workflow-panel">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Step-by-step</p>
          <h2>Attack workflow vs. defense</h2>
        </div>
      </div>
      <p class="muted">The diagram describes the lattice path and related defenses. The panels show the evidence available for this run.</p>
      ${renderAttackVsDefensePanel()}
      ${diagnostic}
    </section>
  `;
}

/** MEDIUM #5: for nonce reuse (PS3), the whole recovery is two lines of algebra a
 *  newcomer can follow with no lattice theory. Show them with the real r/s/h/k/d. */
function renderNonceReuseDerivation(analysis: AnalysisBundle): string {
  const alg = analysis.recovery.trace.algebra;
  if (!alg) return '';
  const b = analysis.curve.orderBytes;
  const clip = (v: bigint): string => {
    const hex = formatScalar(v, b);
    return hex.length > 24 ? `${hex.slice(0, 12)}…${hex.slice(-8)}` : hex;
  };
  return `
    <section class="panel span-two reuse-derivation">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Worked derivation — nonce reuse</p>
          <h2>Two signatures, no lattice needed</h2>
        </div>
      </div>
      <p class="muted">Because the same nonce <code>k</code> signed both messages, the two
      signatures share the same <code>r</code>. That collapses two equations in two unknowns
      into direct arithmetic — the exact break behind the 2010 PS3 key recovery:</p>
      <div class="derivation-steps">
        <div class="derivation-step">
          <span class="step-tag">1. same nonce ⟹ same r</span>
          <code>r₁ = r₂ = ${clip(alg.r)}</code>
        </div>
        <div class="derivation-step">
          <span class="step-tag">2. solve for the nonce k</span>
          <code>k = (h₁ − h₂)·(s₁ − s₂)⁻¹ mod n</code>
          <code class="derivation-sub">= (${clip(alg.h1)} − ${clip(alg.h2)})·(${clip(alg.s1)} − ${clip(alg.s2)})⁻¹</code>
          <code class="derivation-result">k = ${clip(alg.k)}</code>
        </div>
        <div class="derivation-step">
          <span class="step-tag">3. solve for the private key d</span>
          <code>d = (s₁·k − h₁)·r₁⁻¹ mod n</code>
          <code class="derivation-sub">= (${clip(alg.s1)}·${clip(alg.k)} − ${clip(alg.h1)})·${clip(alg.r)}⁻¹</code>
          <code class="derivation-result derivation-key">d = ${clip(alg.d)}</code>
        </div>
      </div>
      <p class="muted">Every number above is from this run; the recovered <code>d</code> matches the
      signer's key byte-for-byte in the panel above.</p>
    </section>
  `;
}

/** Always-visible on-ramp: the one equation the whole attack turns on, shown before any
 *  deep panel so a newcomer meets the concept before the machinery. */
function renderEcdsaCallout(): string {
  return `
    <section class="panel span-two ecdsa-callout" id="one-equation">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Start here</p>
          <h2>The one equation everything hangs on</h2>
        </div>
      </div>
      <p class="callout-lead">Every ECDSA signature satisfies</p>
      <p class="callout-equation"><code>s = k⁻¹(h + r·d) mod n</code></p>
      <p class="muted">
        <code>d</code> is the secret key, <code>k</code> is the one-time <em>nonce</em>, <code>h</code>
        is the message hash, and <code>r, s</code> are the public signature. Rearranged, it is a linear
        congruence <code>r·d − s·k + h ≡ 0 (mod n)</code> with two unknowns, <code>d</code> and <code>k</code>.
        The attack's whole job is to remove enough of the unknown <code>k</code> — via leaked bits or
        reuse — that <code>d</code> falls out. Set a scenario above, then walk the steps below.
      </p>
    </section>
  `;
}

/** Guided walkthrough: gate the deep analysis panels behind four step tabs that mirror the
 *  pipeline strip (Sign → Build HNP → Reduce → Extract), so a newcomer follows an order
 *  instead of hitting the lattice matrices first. Purely presentational; JS in rerender()
 *  toggles which panel is visible. Content is the real analysis output, unchanged. */
const GUIDED_STEPS: Array<{ key: string; label: string; blurb: string }> = [
  { key: 'sign', label: '1 · Sign', blurb: 'The captured signatures and their leaked nonce bits — the raw evidence.' },
  { key: 'build', label: '2 · Build HNP', blurb: 'How each signature becomes one lattice row, and the full starting basis.' },
  { key: 'reduce', label: '3 · Reduce', blurb: 'LLL shortens the basis; watch the vectors collapse and see the key row surface.' },
  { key: 'extract', label: '4 · Extract', blurb: 'Read the private key out of the short vector and verify it byte-for-byte.' },
];

function renderStepTabs(activeKey: string): string {
  const tabs = GUIDED_STEPS.map((step, i) => {
    const active = step.key === activeKey;
    return `<button class="step-tab${active ? ' active' : ''}" type="button" role="tab"
      aria-selected="${active ? 'true' : 'false'}" tabindex="${active ? '0' : '-1'}" data-step-tab="${step.key}"
      id="step-tab-${step.key}" aria-controls="step-panel-${step.key}">${step.label}</button>${
      i < GUIDED_STEPS.length - 1 ? '<span class="step-tab-arrow" aria-hidden="true">›</span>' : ''
    }`;
  }).join('');
  return `<div class="step-tabs" role="tablist" aria-label="Guided attack walkthrough">${tabs}</div>`;
}

function renderGuidedStep(key: string, activeKey: string, body: string): string {
  const step = GUIDED_STEPS.find((s) => s.key === key)!;
  const hidden = key !== activeKey;
  return `
    <div class="step-panel${hidden ? ' step-hidden' : ''}" id="step-panel-${key}"
         role="tabpanel" aria-labelledby="step-tab-${key}" tabindex="0"${hidden ? ' hidden' : ''}>
      <p class="step-blurb">${step.blurb}</p>
      <div class="step-grid">${body}</div>
    </div>
  `;
}

/** The exhibit strip: a jump menu to every exhibit on this one page, then the Challenge. Titles are the
 *  exhibits' own short names (README "Exhibits"); the numbers are hidden from screen readers. */
const EXHIBITS: ReadonlyArray<{ id: string; title: string }> = [
  { id: 'configuration', title: 'Configuration' },
  { id: 'feasibility-slot', title: 'Feasibility gauge' },
  { id: 'one-equation', title: 'The one equation' },
  { id: 'walkthrough', title: 'Guided walkthrough' },
  { id: 'how-it-works', title: 'What this run is doing' },
  { id: 'history', title: 'History & context' },
  { id: 'challenge', title: 'Challenge' },
];

function renderExhibitStrip(): string {
  const items = EXHIBITS.map(({ id, title }, i) =>
    `<li><a class="exhibit-strip-item" href="#${id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${escapeHtml(title)}</a></li>`,
  ).join('');
  return `<nav class="exhibit-strip" aria-label="Exhibits"><ol role="list">${items}</ol></nav>`;
}

function renderApp(state: AppState): string {
  const { config, analysis, loading, error } = state;
  const activeStep = state.activeStep;
  const latticeRecoverySkipped = config.leakMode === 'rfc6979' &&
    analysis?.recovery.trace.mode === 'embedding' && analysis.recovery.recoveredKey === null;

  const summary = loading
    ? `<span class="loading-label"><span class="spinner"></span> Running analysis… <span class="elapsed-badge" id="elapsed-badge">${state.elapsedMs > 0 ? state.elapsedMs + ' ms' : '0 ms'}</span></span>`
    : error
      ? `Analysis failed: ${escapeHtml(error)}`
      : analysis === null
        ? 'Choose a preset or submit parameters to run the attack.'
        : latticeRecoverySkipped
          ? `${analysis.verificationPassed ? 'Signatures verified.' : 'Signature verification did not pass.'} Lattice recovery skipped because this control supplied no nonce bits.`
          : analysis.byteMatch
            ? `Attack recovered the exact signing key in ${analysis.elapsedMs} ms.`
            : 'Analysis complete: no matching key recovered for this run.';
  const landingCard = 'Recover ECDSA private keys from partial nonce leakage — real signatures, real LLL lattice reduction, real byte-for-byte key recovery.';
  const analysisBody = loading
    ? `
        <section class="panel" id="walkthrough">
          <div class="panel-heading">
            <div>
              <p class="eyebrow">Analysis</p>
              <h2>Running computations</h2>
            </div>
          </div>
          <p class="muted">Analysis is running. It normally uses a background worker. Compatibility mode may run on the page’s main thread.</p>
        </section>
      `
    : error
      ? `
        <section class="panel" id="walkthrough">
          <div class="panel-heading">
            <div>
              <p class="eyebrow">Analysis</p>
              <h2>Failed to run</h2>
            </div>
          </div>
          <p class="muted">${escapeHtml(error)}</p>
        </section>
      `
      : analysis === null
        ? `
          <section class="panel" id="walkthrough">
            <div class="panel-heading">
              <div>
                <p class="eyebrow">Analysis</p>
                <h2>Ready to run</h2>
              </div>
            </div>
            <p class="muted">Select a preset or choose Run scenario. The analysis uses the steps for that scenario.</p>
          </section>
        `
        : [
            // STEP 1 — Sign: the raw evidence.
            renderGuidedStep('sign', activeStep, renderSignatureLog(analysis.signatures, analysis.curve)),
            // STEP 2 — Build HNP: signature → row → basis (row construction lives in Lattice View
            // "before" matrix, but the Attack workflow map belongs here as the plan of the build).
            renderGuidedStep('build', activeStep, renderAttackWorkflow(config, analysis)),
            // STEP 3 — Reduce: the lattice geometry + before/after matrices + basis lengths.
            renderGuidedStep(
              'reduce',
              activeStep,
              renderLatticeView(analysis.recovery.trace, analysis.curve, analysis.signatures) +
                renderBasisView(analysis.recovery.trace),
            ),
            // STEP 4 — Extract: read out d, verify it, and (for reuse) the two-line algebra.
            renderGuidedStep(
              'extract',
              activeStep,
              renderRecoveryPanel({
                curve: analysis.curve,
                actualKey: analysis.privateKey,
                recoveredKey: analysis.recovery.recoveredKey,
                publicKey: analysis.publicKey,
                byteMatch: analysis.byteMatch,
                verificationPassed: analysis.verificationPassed,
                trace: analysis.recovery.trace,
                latticeRecoverySkipped,
              }) + renderNonceReuseDerivation(analysis),
            ),
          ].join('');

  const metaPanel = analysis
    ? `
      <section class="panel span-two meta-panel">
        <div class="panel-heading">
          <div>
            <p class="eyebrow">Attack State</p>
            <h2>Execution details</h2>
          </div>
        </div>
        <div class="meta-grid">
          <article>
            <span>Curve</span>
            <strong>${analysis.curve.label}</strong>
          </article>
          <article>
            <span>Public Key</span>
            <code>${bytesToHex(analysis.publicKey).slice(0, 56)}…</code>
          </article>
          <article>
            <span>Signing Key</span>
            <code>${formatScalar(analysis.privateKey, analysis.curve.orderBytes).slice(0, 56)}…</code>
          </article>
          <article>
            <span>Signatures</span>
            <strong>${analysis.signatures.length}</strong>
          </article>
          <article>
            <span>Worker runtime</span>
            <strong>${analysis.elapsedMs} ms</strong>
          </article>
        </div>
      </section>
    `
    : '';

  return `
    <a class="skip-link" href="#main-content">Skip to the lesson panels</a>
    <div class="app-shell">
      <div class="hero">
        <header class="cl-hero">
          <div class="cl-hero-main">
            <h1 class="cl-hero-title">Nonce Lattice</h1>
            <p class="cl-hero-sub">ECDSA · Hidden Number Problem · LLL</p>
            <p class="cl-hero-desc">See how leaked ECDSA nonce bits create a lattice problem. The separate nonce-reuse mode illustrates what can happen if the signer uses the same nonce on different messages.</p>
          </div>
          <aside class="cl-hero-why" aria-label="Why it matters">
            <span class="cl-hero-why-label">WHY IT MATTERS</span>
            <p class="cl-hero-why-text">Partial nonce leakage across signatures can threaten the ECDSA signing key. The effect depends on what leaks and how much evidence is available. The PlayStation 3 signing failure was a separate case of nonce reuse across messages.</p>
          </aside>
        </header>
        <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>
      </div>
      ${renderExhibitStrip()}
      <div class="dashboard-grid" id="main-content" tabindex="-1">
        <div class="panel span-two hero-copy">
          <p class="eyebrow">Attacks · ECDSA · Lattice Crypto</p>
          <p class="lead">${landingCard}</p>
          <div class="chip-row">
            <span>ECDSA</span>
            <span>Hidden Number Problem</span>
            <span>LLL Reduction</span>
            <span>Nonce Bias</span>
            <span>secp256k1 / P-256</span>
          </div>
          ${renderPipeline(config, analysis, loading)}
          <p class="scenario-line">${scenarioDescription(config)}</p>
          <p class="summary-line" role="status">${summary}</p>
        </div>
        ${renderConfigPanel(config)}
        <div id="feasibility-slot" class="span-two">${renderFeasibility(config, curveMap[config.curve] ?? secp256k1Curve, state.sweep)}</div>
        ${renderEcdsaCallout()}
        <div class="analysis-evidence">
        ${/* Gated on `!error` as well as `analysis`: the step PANELS are replaced by
             the failure section in the error branch, so rendering the tabs there
             leaves every `aria-controls` pointing at an id that does not exist —
             a critical `aria-valid-attr-value` failure. The loading branch
             replaces them too, so it is excluded on the same grounds. */ ''}
        ${analysis && !error && !loading ? `<div class="span-two guided-walkthrough" id="walkthrough">
          <div class="panel-heading guided-heading">
            <div>
              <p class="eyebrow">Guided walkthrough</p>
              <h2>Follow the attack step by step</h2>
            </div>
          </div>
          <p class="muted guided-lead">These four tabs organize the signed samples and analysis. The status above identifies which steps have evidence or were skipped.</p>
          ${renderStepTabs(activeStep)}
        </div>` : ''}
        ${analysisBody}
        ${renderHowItWorks(config, analysis)}
        </div>
        <details class="history-section span-two" id="history">
          <summary><span class="history-eyebrow">History &amp; context</span> Real-world case studies, timeline, and related labs</summary>
          <div class="history-body">
            ${renderCaseStudies()}
            ${renderTimeline()}
            ${renderCrossReferences()}
          </div>
        </details>
        ${metaPanel}
      </div>
    </div>
  `;
}

export function mountApp(rootOrNull: HTMLDivElement | null, onRender?: () => void): void {
  if (!rootOrNull) {
    throw new Error('App root not found');
  }
  const root: HTMLDivElement = rootOrNull;

  const state: AppState = {
    config: loadSavedConfig(),
    analysis: null,
    loading: false,
    error: null,
    elapsedMs: 0,
    activeStep: 'sign',
    sweep: { plan: null, probes: [], running: false, error: null, columns: [] },
  };
  let activeRequestId = 0;
  let analysisRetired = false;
  let analysisWorker = createAnalysisWorker();
  let elapsedInterval: ReturnType<typeof setInterval> | null = null;
  let elapsedStart = 0;
  let sweepWorker: Worker | null = null;
  let sweepId = 0;
  /** Bumped on every sweep-state change so `paintFeasibility` knows to redraw. */
  let sweepRevision = 0;
  let lastPaintKey = '';

  function createAnalysisWorker(): Worker {
    const worker = new Worker(new URL('./analysis-worker.ts', import.meta.url), { type: 'module' });
    worker.addEventListener('message', (event: MessageEvent<AnalysisResponse>) => {
      if (event.data.requestId !== activeRequestId) {
        return;
      }

      stopElapsedTimer();
      state.loading = false;
      if (event.data.error) {
        if (isCloneSerializationError(event.data.error)) {
          // Fallback for stale worker bundles that still post non-cloneable data.
          try {
            state.analysis = runAnalysis(state.config);
            state.error = null;
          } catch (fallbackError) {
            state.analysis = null;
            state.error = fallbackError instanceof Error ? fallbackError.message : event.data.error;
          }
        } else {
          state.analysis = null;
          state.error = event.data.error;
        }
      } else if (event.data.analysis) {
        const wire = event.data.analysis;
        const curve = curveMap[wire.curveId] ?? secp256k1Curve;
        state.analysis = { ...wire, curve } satisfies AnalysisBundle;
        state.error = null;
      } else {
        state.analysis = null;
        state.error = null;
      }
      rerender();
    });
    worker.addEventListener('error', () => {
      if (worker !== analysisWorker || !state.loading) {
        return;
      }

      stopElapsedTimer();
      state.loading = false;
      state.analysis = null;
      state.error = 'Background analysis worker failed.';
      rerender();
    });
    return worker;
  }

  function startElapsedTimer(): void {
    stopElapsedTimer();
    elapsedStart = Date.now();
    state.elapsedMs = 0;
    elapsedInterval = setInterval(() => {
      state.elapsedMs = Date.now() - elapsedStart;
      const badge = document.getElementById('elapsed-badge');
      if (badge) {
        badge.textContent = state.elapsedMs + ' ms';
      }
    }, 100);
  }

  function stopElapsedTimer(): void {
    if (elapsedInterval !== null) {
      clearInterval(elapsedInterval);
      elapsedInterval = null;
    }
  }

  const queueAnalysis = (config: AppConfigView) => {
    state.config = normalizeConfig(config);
    analysisRetired = false;
    saveConfig(state.config);
    state.loading = true;
    state.analysis = null;
    state.error = null;
    state.elapsedMs = 0;
    state.activeStep = 'sign';
    activeRequestId += 1;
    analysisWorker.terminate();
    analysisWorker = createAnalysisWorker();
    rerender();
    startElapsedTimer();
    const request: AnalysisRequest = {
      requestId: activeRequestId,
      config: state.config,
    };
    analysisWorker.postMessage(request);
  };

  function retireAnalysis(): void {
    if (analysisRetired) return;
    analysisRetired = true;
    activeRequestId += 1;
    analysisWorker.terminate();
    stopElapsedTimer();
    state.analysis = null;
    state.loading = false;
    state.error = null;
    root.querySelector<HTMLElement>('.attack-pipeline')!.hidden = true;
    root.querySelector<HTMLElement>('.analysis-evidence')!.hidden = true;
    const meta = root.querySelector<HTMLElement>('.meta-panel');
    if (meta) meta.hidden = true;
    root.querySelector<HTMLElement>('.summary-line')!.textContent = 'Settings changed. Submit the new settings to run an analysis.';
  }

  /** Identity of a painted gauge: the config it was drawn for plus a counter that
   *  ticks whenever the sweep state changes. Repainting is skipped when neither
   *  moved — otherwise a `change` event fired by a control losing focus replaces
   *  the panel between a button's mousedown and mouseup, and the click that was
   *  in flight is silently lost. */
  function paintKey(config: AppConfigView): string {
    return `${JSON.stringify(config)}|${sweepRevision}`;
  }

  /** Re-render just the feasibility gauge (model curves, measured overlay, sweep
   *  table) for a config, and re-attach the sweep button that render replaced. */
  function paintFeasibility(config: AppConfigView): void {
    const slot = root.querySelector<HTMLDivElement>('#feasibility-slot');
    if (!slot) return;
    const key = paintKey(config);
    if (key === lastPaintKey) return;
    slot.innerHTML = renderFeasibility(config, curveMap[config.curve] ?? secp256k1Curve, state.sweep);
    lastPaintKey = key;
    bindSweepButton();
  }

  function currentConfig(): AppConfigView {
    const form = root.querySelector<HTMLFormElement>('#attack-config-form');
    return form ? readConfig(form) : state.config;
  }

  function bindSweepButton(): void {
    const button = root.querySelector<HTMLButtonElement>('[data-measure-boundary]');
    button?.addEventListener('click', () => {
      startSweep(currentConfig());
    });
  }

  /**
   * Measure the feasibility boundary instead of drawing it: run the full attack
   * for real, several times, at each rung of a ladder straddling the information
   * floor. Results stream back rung by rung.
   */
  function startSweep(config: AppConfigView): void {
    if (state.sweep.running) return;
    const normalized = normalizeConfig(config);
    const curve = curveMap[normalized.curve] ?? secp256k1Curve;
    const plan = planLadder(normalized, curve);

    state.sweep = { ...state.sweep, plan, probes: [], error: null, running: false };
    sweepRevision += 1;
    if (plan.refusal) {
      // Nothing to run — the panel states the reason rather than inventing a curve.
      paintFeasibility(normalized);
      return;
    }

    state.sweep.columns = state.sweep.columns.filter((column) =>
      column.signatureCount !== plan.signatureCount ||
      column.curveId !== plan.curveId ||
      column.leakMode !== plan.leakMode,
    );
    state.sweep.running = true;
    sweepRevision += 1;
    paintFeasibility(normalized);

    sweepId += 1;
    const id = sweepId;
    sweepWorker?.terminate();
    sweepWorker = new Worker(new URL('./boundary-worker.ts', import.meta.url), { type: 'module' });
    sweepWorker.addEventListener('message', (event: MessageEvent<SweepProgress>) => {
      if (id !== sweepId || event.data.sweepId !== id || !state.sweep.running) return;
      sweepRevision += 1;
      if (event.data.probe) {
        state.sweep.probes = [...state.sweep.probes, event.data.probe as ProbeResult];
      }
      if (event.data.error) {
        state.sweep.error = event.data.error;
      }
      if (event.data.done) {
        state.sweep.running = false;
        const finishedPlan = state.sweep.plan;
        if (finishedPlan && !state.sweep.error && state.sweep.probes.length === finishedPlan.levels.length) {
          const summary = summarizeSweep(finishedPlan, state.sweep.probes);
          if (summary.measuredBits !== null) {
            const column: MeasuredColumn = {
              signatureCount: finishedPlan.signatureCount,
              curveId: finishedPlan.curveId,
              leakMode: finishedPlan.leakMode,
              measuredBits: summary.measuredBits,
              measuredRate: summary.measuredRate ?? 0,
            };
            state.sweep.columns.push(column);
          }
        }
      }
      paintFeasibility(currentConfig());
    });
    sweepWorker.addEventListener('error', () => {
      if (id !== sweepId || !state.sweep.running) return;
      state.sweep.running = false;
      state.sweep.error = 'The boundary sweep worker failed.';
      sweepRevision += 1;
      paintFeasibility(currentConfig());
    });

    const request: SweepRequest = {
      sweepId: id,
      config: normalized,
      levels: plan.levels,
      trials: TRIALS_PER_LEVEL,
    };
    sweepWorker.postMessage(request);
  }

  const rerender = () => {
    const focused = document.activeElement;
    let focusSelector: string | null = null;
    if (focused instanceof HTMLElement && root.contains(focused)) {
      if (focused.dataset.preset) {
        focusSelector = `[data-preset="${CSS.escape(focused.dataset.preset)}"]`;
      } else if (focused.matches('.exhibit-strip a')) {
        focusSelector = `.exhibit-strip a[href="${CSS.escape(focused.getAttribute('href') ?? '')}"]`;
      } else if (focused.closest('#attack-config-form')) {
        const name = focused.getAttribute('name');
        focusSelector = name
          ? `#attack-config-form [name="${CSS.escape(name)}"]`
          : '#attack-config-form button[type="submit"]';
      }
    }
    root.innerHTML = renderApp(state);
    lastPaintKey = paintKey(state.config);

    const presetButtons = root.querySelectorAll<HTMLButtonElement>('[data-preset]');
    presetButtons.forEach((button) => {
      button.addEventListener('click', () => {
        const preset = button.dataset.preset;
        if (!preset || !presets[preset]) {
          return;
        }
        queueAnalysis({ ...presets[preset] });
      });
    });

    const form = root.querySelector<HTMLFormElement>('#attack-config-form');
    form?.addEventListener('submit', (event) => {
      event.preventDefault();
      queueAnalysis(readConfig(form));
    });

    // Refresh the setting description and gauge without starting a new analysis.
    if (form) {
      const scenario = root.querySelector<HTMLParagraphElement>('.scenario-line');
      const leakMode = form.querySelector<HTMLSelectElement>('select[name="leakMode"]')!;
      const leakInputs = form.querySelectorAll<HTMLInputElement | HTMLSelectElement>('[data-leak-input]');
      const syncLeakInputs = () => {
        for (const input of leakInputs) input.disabled = leakMode.value === 'rfc6979';
      };
      syncLeakInputs();
      const updatePreview = () => {
        syncLeakInputs();
        const config = readConfig(form);
        if (JSON.stringify(config) !== JSON.stringify(state.config)) retireAnalysis();
        if (scenario) scenario.textContent = scenarioDescription(config);
        paintFeasibility(config);
      };
      form.addEventListener('input', updatePreview);
      form.addEventListener('change', updatePreview);
    }
    bindSweepButton();

    // Guided walkthrough step tabs: switch which step panel is visible without a full
    // re-render (so we don't re-run the attack or restart the LLL animation unnecessarily).
    const stepTabs = Array.from(root.querySelectorAll<HTMLButtonElement>('[data-step-tab]'));
    const selectStep = (tab: HTMLButtonElement) => {
      const key = tab.dataset.stepTab;
      if (!key) return;
      state.activeStep = key;
      stepTabs.forEach((candidate) => {
        const selected = candidate === tab;
        candidate.classList.toggle('active', selected);
        candidate.setAttribute('aria-selected', String(selected));
        candidate.tabIndex = selected ? 0 : -1;
      });
      root.querySelectorAll<HTMLElement>('.step-panel').forEach((panel) => {
        const show = panel.id === `step-panel-${key}`;
        panel.classList.toggle('step-hidden', !show);
        panel.hidden = !show;
      });
    };
    stepTabs.forEach((tab, index) => {
      tab.addEventListener('click', () => selectStep(tab));
      tab.addEventListener('keydown', (event) => {
        let next: number;
        switch (event.key) {
          case 'ArrowLeft': next = (index + stepTabs.length - 1) % stepTabs.length; break;
          case 'ArrowRight': next = (index + 1) % stepTabs.length; break;
          case 'Home': next = 0; break;
          case 'End': next = stepTabs.length - 1; break;
          default: return;
        }
        event.preventDefault();
        const nextTab = stepTabs[next]!;
        selectStep(nextTab);
        nextTab.focus();
      });
    });

    // Copy-to-clipboard buttons
    root.querySelectorAll<HTMLButtonElement>('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const text = btn.dataset.copy ?? '';
        navigator.clipboard?.writeText(text).then(() => {
          btn.classList.add('copied');
          btn.textContent = 'copied!';
          setTimeout(() => {
            btn.classList.remove('copied');
            btn.textContent = 'copy';
          }, 1800);
        }).catch(() => {/* silently ignore copy failures */});
      });
    });

    if (focusSelector) root.querySelector<HTMLElement>(focusSelector)?.focus({ preventScroll: true });
    onRender?.();
  };

  rerender();
  queueAnalysis(state.config);
}
