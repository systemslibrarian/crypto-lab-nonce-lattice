import { bytesToHex, formatScalar } from '../crypto/modular';
import type { AttackTrace, CurveContext } from '../types';

export interface RecoveryPanelData {
  curve: CurveContext;
  actualKey: bigint;
  recoveredKey: bigint | null;
  publicKey: Uint8Array;
  byteMatch: boolean;
  verificationPassed: boolean;
  trace: AttackTrace;
  latticeRecoverySkipped?: boolean;
}

function renderKeyCompare(actual: string, recovered: string | null): string {
  // Render even on a perfect match (the default, expected outcome). An all-green
  // 32-byte grid is the demo's best emotional beat — "every byte came back."
  if (!recovered) return '';
  const maxLen = Math.max(actual.length, recovered.length);
  const a = actual.padStart(maxLen, '0');
  const r = recovered.padStart(maxLen, '0');
  // Split into 2-char byte hex groups
  const aBytes: string[] = [];
  const rBytes: string[] = [];
  for (let i = 0; i < maxLen; i += 2) {
    aBytes.push(a.slice(i, i + 2));
    rBytes.push(r.slice(i, i + 2));
  }
  const matchedCount = aBytes.filter((b, i) => b === rBytes[i]).length;
  const allMatch = matchedCount === aBytes.length;
  const aHtml = aBytes.map((b, i) => {
    const cls = b === rBytes[i] ? 'match' : 'mismatch';
    return `<span class="key-byte ${cls}">${b}</span>`;
  }).join('');
  const rHtml = rBytes.map((b, i) => {
    const cls = b === aBytes[i] ? 'match' : 'mismatch';
    return `<span class="key-byte ${cls}">${b}</span>`;
  }).join('');
  const caption = allMatch
    ? `every one of the ${aBytes.length} bytes of the private key was reconstructed from public signatures + leaked nonce bits.`
    : `${matchedCount} of ${aBytes.length} bytes matched — the recovered candidate is not the signing key (recovery did not fully succeed for this configuration).`;
  return `
    <div class="key-compare">
      <div class="key-compare-labels">
        <span>signer's actual key</span>
        <span>recovered from the attack</span>
      </div>
      <div class="key-compare-row" role="group" aria-label="Actual key bytes">${aHtml}</div>
      <div class="key-compare-row" role="group" aria-label="Recovered key bytes">${rHtml}</div>
      <p class="key-compare-caption ${allMatch ? 'success' : 'partial'}">${caption}</p>
    </div>`;
}

export function renderRecoveryPanel(data: RecoveryPanelData): string {
  const actualHex = formatScalar(data.actualKey, data.curve.orderBytes);
  const recoveredHex = data.recoveredKey === null ? null : formatScalar(data.recoveredKey, data.curve.orderBytes);
  const recovered = recoveredHex ?? (data.latticeRecoverySkipped ? 'no candidate available' : 'not recovered');
  const statusClass = data.latticeRecoverySkipped ? 'skipped' : data.byteMatch ? 'success' : 'failure';
  const statusText = data.latticeRecoverySkipped
    ? 'LATTICE RECOVERY SKIPPED'
    : data.byteMatch ? '✓ PRIVATE KEY RECOVERED' : '✗ ANALYSIS COMPLETE — KEY NOT RECOVERED';
  const keyValidation = data.latticeRecoverySkipped
    ? 'No candidate to compare'
    : data.byteMatch ? 'byte-for-byte match ✓' : 'no match';
  const diagnostics = data.trace.diagnostics.map((line) => `<li>${line}</li>`).join('');

  return `
    <section class="panel recovery-panel">
      <div class="recovery-banner ${statusClass}" role="status" aria-live="polite" aria-atomic="true">
        <span>${statusText}</span>
      </div>
      <div class="recovery-grid">
        <article class="key-card">
          <div class="key-card-header">
            <p class="eyebrow">Signing Key</p>
            <button class="copy-btn" type="button" data-copy="${actualHex}">copy</button>
          </div>
          <code>${actualHex}</code>
        </article>
        <article class="key-card">
          <div class="key-card-header">
            <p class="eyebrow">Recovered Key</p>
            ${recoveredHex ? `<button class="copy-btn" type="button" data-copy="${recoveredHex}">copy</button>` : ''}
          </div>
          <code>${recovered}</code>
        </article>
        <article class="key-card">
          <div class="key-card-header">
            <p class="eyebrow">Public Key</p>
            <button class="copy-btn" type="button" data-copy="${bytesToHex(data.publicKey)}">copy</button>
          </div>
          <code>${bytesToHex(data.publicKey).slice(0, 48)}…</code>
        </article>
        <article class="key-card">
          <p class="eyebrow">Validation</p>
          <strong>${keyValidation}</strong>
          <span>${data.verificationPassed ? 'all signatures verify ✓' : 'verification mismatch detected'}</span>
        </article>
      </div>
      ${renderKeyCompare(actualHex, recoveredHex)}
      <div class="info-stack">
        <article class="callout">
          <p class="eyebrow">Recovery Panel</p>
          <h2>Diagnostics</h2>
          <ul>${diagnostics}</ul>
        </article>
        <details class="callout" open>
          <summary>What's Real, What's Simulated</summary>
          <div class="details-body">
            <p><strong>Real in this demo:</strong></p>
            <ul>
              <li>Every ECDSA signature is produced with real secp256k1 or P-256 arithmetic.</li>
              <li>Every scalar multiplication uses the actual curve base point and order.</li>
              <li>LLL reduction runs on exact bigint lattice vectors; the Gram-Schmidt coefficients that steer the reduction are computed in floating point (an approximate/heuristic LLL), which is why recovery needs enough signatures to clear the numerical margin.</li>
              <li>The HNP lattice uses the Nguyen-Shparlinski reduction and validates the recovered key through Q = dG, so a reported hit is always a real key match.</li>
            </ul>
            <p><strong>Simulated for browser context:</strong></p>
            <ul>
              <li>The signer and attacker share one tab, even though a real attacker only sees public artifacts.</li>
              <li>The bit-leakage modes supply selected nonce bits directly. Separate settings model nonce reuse or a fixed prefix.</li>
              <li>The normal analysis runs in a background worker. The measured sweep uses a separate worker. A compatibility fallback can run ordinary analysis on the main thread. Signature counts are bounded for responsiveness.</li>
            </ul>
            <p><strong>Not included:</strong></p>
            <ul>
              <li>BKZ, sieving, threshold-ECDSA bias recovery, and dual-lattice variants.</li>
            </ul>
          </div>
        </details>
        <article class="callout prose-card">
          <p class="eyebrow">Educational Insight</p>
          <h2>Why this works</h2>
          <p>ECDSA signs with <code>s = k⁻¹(h + rd)</code>, so every signature gives one equation linking the nonce and the secret key. Knowing a few bits does not by itself guarantee recovery. Whether a collection of partial observations supports recovery depends on the leakage model, the signatures available and the parameters.</p>
          <p><a href="https://www.rfc-editor.org/rfc/rfc6979.html#section-3.2">RFC 6979 §3.2</a> derives <code>k</code> using an HMAC-based generator seeded with the encoded private key and processed message hash. This removes the need for fresh randomness at signing time. Key generation still needs good randomness. <a href="https://www.rfc-editor.org/rfc/rfc6979.html#section-4">RFC 6979 §4</a> warns that signing still needs side-channel defenses.</p>
          <p>Timing, cache, power and electromagnetic observations can provide noisy or indirect information about a nonce. The kind of information depends on the implementation and measurement. This lesson supplies known bits directly.</p>
        </article>
      </div>
    </section>
  `;
}
