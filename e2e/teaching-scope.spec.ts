import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('keyboard focus stays on Defender and submit through a configuration redraw', async ({ page }) => {
  await page.addInitScript(() => {
    class PausedWorker extends EventTarget {
      postMessage({ requestId }: { requestId: number }): void {
        window.addEventListener('complete-classroom-request', () => {
          this.dispatchEvent(new MessageEvent('message', {
            data: { requestId, error: 'Classroom worker test result' },
          }));
        }, { once: true });
      }
      terminate(): void {}
    }
    Object.defineProperty(window, 'Worker', { value: PausedWorker });
  });
  await page.goto('.');
  const defender = page.getByRole('button', { name: /Defender/ });
  await defender.press('Enter');
  await expect(defender).toBeFocused();
  await expect(page.getByRole('group', { name: 'Analysis steps' })).toContainText('LLL Reduce: Skipped');
  await page.evaluate(() => window.dispatchEvent(new Event('complete-classroom-request')));
  await expect(page.locator('.summary-line')).toContainText('Classroom worker test result');
  await expect(defender).toBeFocused();

  const submit = page.getByRole('button', { name: 'Run scenario' });
  await submit.press('Enter');
  await expect(submit).toBeFocused();
  await page.evaluate(() => window.dispatchEvent(new Event('complete-classroom-request')));
  await expect(submit).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('.config-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('editing draft settings retires analysis and preserves the focused input', async ({ page }) => {
  await page.addInitScript(() => {
    class HeldWorker extends EventTarget {
      postMessage(request: { requestId: number }): void {
        window.addEventListener('late-classroom-reply', () => {
          this.dispatchEvent(new MessageEvent('message', { data: { requestId: request.requestId, error: 'Reply from the previous run' } }));
        }, { once: true });
      }
      terminate(): void {}
    }
    Object.defineProperty(window, 'Worker', { value: HeldWorker });
  });
  await page.goto('.');
  await expect(page.locator('.loading-label')).toBeVisible();
  const count = page.getByLabel('Signature Count');
  await count.fill('17');
  await page.evaluate(() => window.dispatchEvent(new Event('late-classroom-reply')));
  await expect(count).toHaveValue('17');
  await expect(count).toBeFocused();
  await expect(page.locator('.summary-line')).toContainText('Settings changed');
  await expect(page.getByRole('group', { name: 'Analysis steps' })).toBeHidden();
  await expect(page.locator('.analysis-evidence')).toBeHidden();
  await expect(page.locator('.recovery-banner')).toHaveCount(0);
  await page.getByRole('button', { name: 'Run scenario' }).click();
  await expect(count).toHaveValue('17');
  await expect(page.locator('.loading-label')).toBeVisible();
  const result = await new AxeBuilder({ page }).include('.hero-copy').include('.config-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('the deterministic control distinguishes repeat signing from RNG failure', async ({ page }) => {
  await page.addInitScript(() => {
    class PausedWorker extends EventTarget {
      postMessage(): void {}
      terminate(): void {}
    }
    Object.defineProperty(window, 'Worker', { value: PausedWorker });
  });
  await page.goto('.');
  await expect(page.getByRole('button', { name: /MSB Demo/ })).toHaveAttribute('title', 'Classroom preset with known high bits');
  await expect(page.getByRole('button', { name: /LSB Demo/ })).toHaveAttribute('title', 'Classroom preset with known low bits');
  await expect(page.getByRole('button', { name: /Defender/ })).toHaveAttribute('title', 'RFC 6979 comparison with no nonce bits supplied');
  await page.locator('[data-preset="defender"]').click();
  const pipeline = page.getByRole('group', { name: 'Analysis steps' });
  await expect(pipeline).toContainText('Build HNP: Skipped');
  await expect(pipeline).toContainText('LLL Reduce: Skipped');
  await expect(pipeline).toContainText('Extract Key: Skipped');
  await expect(page.locator('#elapsed-badge')).toHaveText(/^[1-9]\d{3,} ms$/);
  await expect(pipeline.locator('.done')).toHaveCount(0);
  await expect(pipeline).toContainText('Sign: Awaiting result');
  const walkthrough = page.locator('.explain-panel');
  await expect(walkthrough).toContainText('This scenario skips matrix construction and LLL reduction.');
  await expect(walkthrough).toContainText('Signing the same message with the same key and settings repeats the nonce by design.');
  await expect(walkthrough).toContainText('This control supplies no known nonce bits.');
  await expect(walkthrough).toContainText('Signing still needs side-channel defenses.');
  await expect(page.locator('.recovery-banner')).toHaveCount(0);
  const result = await new AxeBuilder({ page }).include('.explain-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('deterministic signing ignores leak inputs and submits the control without nonce bits', async ({ page }) => {
  await page.addInitScript(() => {
    class PausedWorker extends EventTarget {
      postMessage({ config }: { config: { leakMode: string; leakedBits: number } }): void {
        document.body.dataset.classroomRequest = `${config.leakMode}:${config.leakedBits}`;
      }
      terminate(): void {}
    }
    Object.defineProperty(window, 'Worker', { value: PausedWorker });
  });
  await page.goto('.');
  const mode = page.getByLabel('Leak Mode');
  const size = page.getByLabel('Leak Size (bits)');
  await size.fill('99');
  await mode.selectOption('rfc6979');
  await expect(size).toBeDisabled();
  await expect(page.getByLabel('Fixed Prefix Variant')).toBeDisabled();
  await expect(page.getByLabel('Fixed Prefix (hex, optional)')).toBeDisabled();
  await expect(mode.locator('option:checked')).toHaveText('RFC 6979 — no nonce bits supplied');
  await mode.selectOption('msb');
  await expect(size).toBeEnabled();
  await expect(size).toHaveValue('99');
  await mode.selectOption('rfc6979');
  const submit = page.getByRole('button', { name: 'Run scenario' });
  await submit.press('Enter');
  await expect(submit).toBeFocused();
  await expect(page.locator('body')).toHaveAttribute('data-classroom-request', 'rfc6979:0');
  await expect(page.getByRole('group', { name: 'Analysis steps' })).toContainText('LLL Reduce: Skipped');
  await expect(page.locator('.recovery-banner')).toHaveCount(0);
  const result = await new AxeBuilder({ page }).include('.config-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('a failed worker does not leave completed analysis steps', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.addInitScript(() => {
    class FailingWorker extends EventTarget {
      postMessage(message: { requestId: number }): void {
        setTimeout(() => this.dispatchEvent(new MessageEvent('message', {
          data: { requestId: message.requestId, error: 'Classroom worker test error' },
        })), 0);
      }
      terminate(): void {}
    }
    Object.defineProperty(window, 'Worker', { value: FailingWorker });
  });
  await page.goto('.');
  await expect(page.locator('.summary-line')).toContainText('Classroom worker test error');
  const pipeline = page.getByRole('group', { name: 'Analysis steps' });
  await expect(pipeline.locator('.done')).toHaveCount(0);
  await expect(pipeline).toContainText('Build HNP: No confirmed result');
  await expect(pipeline).toContainText('LLL Reduce: No confirmed result');
  await expect(page.locator('.recovery-banner')).toHaveCount(0);
  const result = await new AxeBuilder({ page }).include('.attack-pipeline')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('history, live model controls, and related links preserve their scope', async ({ page }) => {
  // The default page queues analysis on startup. Keep that analysis pending
  // while exercising the text, native links and model-only form changes.
  await page.addInitScript(() => {
    class PausedWorker extends EventTarget {
      postMessage(): void {}
      terminate(): void {}
    }
    Object.defineProperty(window, 'Worker', { value: PausedWorker });
  });
  await page.goto('.');
  await expect(page.locator('.loading-label')).toBeVisible();
  // The recovery panel is rendered only after analysis. Verify its shipped
  // text without launching a recovery computation.
  const entry = await page.locator('script[type="module"][src]').getAttribute('src');
  expect(entry).not.toBeNull();
  const bundle = await page.request.get(new URL(entry!, page.url()).href);
  expect(bundle.ok()).toBe(true);
  const wording = await bundle.text();
  expect(wording).toContain('Knowing a few bits does not by itself guarantee recovery.');
  expect(wording).toContain('depends on the leakage model, the signatures available and the parameters');
  await expect(page.locator('.cl-hero-why-text')).toContainText('separate case of nonce reuse');
  await expect(page.getByText('Compatibility mode may run on the page’s main thread.', { exact: false })).toBeVisible();
  await page.getByLabel('Leak Size (bits)').fill('5');
  await expect(page.locator('.feasibility-plot-wrap')).toHaveAccessibleName(/5 leaked bits/);
  await page.locator('select[name="leakMode"]').selectOption('msb');
  await expect(page.locator('.scenario-line')).toContainText('selected number of high bits');
  await expect(page.locator('.scenario-line')).not.toContainText('24 known');
  await page.locator('select[name="leakMode"]').selectOption('lsb');
  await expect(page.locator('.scenario-line')).toContainText('selected number of low bits');
  await page.locator('select[name="leakMode"]').selectOption('msb');
  await expect(page.locator('.recovery-banner')).toHaveCount(0);

  await page.getByLabel('Signature Count').fill('12');
  await page.getByLabel('Leak Size (bits)').fill('22');
  await expect(page.locator('.feasibility-badge')).toHaveText('MARGINAL');
  await expect(page.locator('.feasibility-region')).toContainText('Neither curve establishes');
  for (const mode of ['rfc6979', 'fixed-constant']) {
    await page.locator('select[name="leakMode"]').selectOption(mode);
    await expect(page.locator('.feasibility-badge')).toHaveCount(0);
    await expect(page.locator('.feasibility-svg .marker')).toHaveCount(0);
    await expect(page.locator('.feasibility-plot-wrap')).toHaveAccessibleName(/Reference curves only/);
    await expect(page.locator('.recovery-banner')).toHaveCount(0);
  }
  await page.locator('select[name="leakMode"]').selectOption('fixed-prefix');
  await page.getByLabel('Fixed Prefix Variant').selectOption('constant-nonce');
  await expect(page.locator('.feasibility-badge')).toHaveCount(0);
  await expect(page.locator('.feasibility-svg .marker')).toHaveCount(0);
  await page.locator('[data-measure-boundary]').click();
  await expect(page.locator('[data-sweep-refusal]')).toContainText('no leaked-bits axis');
  await expect(page.locator('[data-sweep-table]')).toHaveCount(0);
  await page.getByLabel('Fixed Prefix Variant').selectOption('random-tail');
  await expect(page.locator('[data-sweep-refusal]')).toHaveCount(0);
  await expect(page.locator('.feasibility-svg .marker')).toBeVisible();

  await page.locator('.history-section > summary').click();
  const studies = page.locator('.history-section .details-stack details');
  await studies.filter({ hasText: 'the lattice framing' }).locator('summary').click();
  await expect(studies.filter({ hasText: 'the lattice framing' })).toContainText('partially known nonces in DSA');
  await expect(studies.filter({ hasText: 'the lattice framing' })).toContainText('The gauge models this classroom setup');
  await studies.filter({ hasText: 'Minerva (2019)' }).locator('summary').click();
  await expect(studies.filter({ hasText: 'Minerva (2019)' })).toContainText("nonce's bit length");

  const cards = page.locator('.history-section .link-card');
  await expect(cards).toHaveCount(4);
  for (const card of await cards.all()) {
    const title = await card.locator('strong').innerText();
    const description = await card.locator('span').first().innerText();
    await expect(card).toHaveAccessibleName(`${title} ${description} (opens in a new tab)`);
  }
  const result = await new AxeBuilder({ page })
    .include('.history-section .card-grid')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(result.violations).toEqual([]);
});

test('guided tabs support keyboard navigation and an unconfirmed result does not infer its cause', async ({ page }) => {
  await page.addInitScript(() => {
    class ReportOnlyWorker extends EventTarget {
      postMessage({ requestId }: { requestId: number }): void {
        // Deliver a classroom UI fixture without running signing or recovery.
        setTimeout(() => this.dispatchEvent(new MessageEvent('message', {
          data: { requestId, analysis: {
            curveId: 'secp256k1',
            privateKey: 1n,
            publicKey: new Uint8Array(),
            signatures: [],
            recovery: { recoveredKey: null, matches: false, trace: { mode: 'embedding', diagnostics: [] } },
            verificationPassed: false,
            byteMatch: false,
            elapsedMs: 0,
          } },
        })), 0);
      }
      terminate(): void {}
    }
    Object.defineProperty(window, 'Worker', { value: ReportOnlyWorker });
  });
  await page.goto('.');
  await page.getByLabel('Signature Count').fill('4');
  await page.getByRole('button', { name: 'Run scenario' }).click();
  await expect(page.locator('.summary-line')).toContainText('no matching key recovered');
  const tabs = page.getByRole('tablist', { name: 'Guided attack walkthrough' });
  const sign = tabs.getByRole('tab', { name: '1 · Sign' });
  const build = tabs.getByRole('tab', { name: '2 · Build HNP' });
  const extract = tabs.getByRole('tab', { name: '4 · Extract' });
  await sign.press('ArrowRight');
  await expect(build).toBeFocused();
  await expect(build).toHaveAttribute('aria-selected', 'true');
  await expect(sign).toHaveAttribute('tabindex', '-1');
  await build.press('End');
  await expect(extract).toBeFocused();
  await extract.press('ArrowRight');
  await expect(sign).toBeFocused();
  await sign.press('ArrowRight');
  const activePanel = page.getByRole('tabpanel', { name: '2 · Build HNP' });
  await expect(activePanel).toBeVisible();
  await build.press('Tab');
  await expect(activePanel).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('.analysis-evidence')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  const diagnosis = page.locator('.workflow-diagnostic');
  await expect(diagnosis).toContainText('The settings alone do not identify why');

  await page.getByRole('button', { name: /PS3 Bug/ }).click();
  await expect(page.locator('.summary-line')).toContainText('no matching key recovered');
  await page.locator('[data-step-tab="build"]').click();
  await expect(diagnosis).toContainText('The nonce-reuse check did not confirm a matching key');

  await page.getByRole('button', { name: /Defender/ }).click();
  await expect(page.locator('.summary-line')).toContainText('no matching key recovered');
  await page.locator('[data-step-tab="build"]').click();
  await expect(diagnosis).toContainText('no side-channel nonce bits');
});
