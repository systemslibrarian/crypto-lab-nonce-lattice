import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('Defender keeps signature verification distinct from skipped lattice recovery', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.addInitScript(() => {
    localStorage.setItem('nonce-lattice-config', JSON.stringify({
      curve: 'p256', leakMode: 'rfc6979', leakedBits: 0, signatureCount: 2,
    }));

    // Supply ordinary signing status without executing either recovery path.
    class SigningEvidenceWorker extends EventTarget {
      postMessage({ requestId, config }: {
        requestId: number;
        config: { curve: string; leakMode: string; signatureCount: number };
      }): void {
        if (config.leakMode !== 'rfc6979') throw new Error('This fixture models the Defender control.');
        setTimeout(() => this.dispatchEvent(new MessageEvent('message', { data: {
          requestId,
          analysis: {
            curveId: config.curve, privateKey: 1n, publicKey: new Uint8Array([4]),
            signatures: [], elapsedMs: 1, verificationPassed: config.signatureCount === 2, byteMatch: false,
            recovery: { recoveredKey: null, matches: false, trace: { mode: 'embedding', diagnostics: [] } },
          },
        } })), 0);
      }
      terminate(): void {}
    }

    Object.defineProperty(window, 'Worker', { value: SigningEvidenceWorker });
  });

  await page.goto('.');
  const summary = page.locator('.summary-line');
  const pipeline = page.getByRole('group', { name: 'Analysis steps' });
  const extractTab = page.getByRole('tab', { name: '4 · Extract' });
  const extract = page.getByRole('tabpanel', { name: '4 · Extract' });
  const banner = extract.locator('.recovery-banner');

  await expect(summary).toContainText('Signatures verified. Lattice recovery skipped');
  await expect(pipeline).toContainText('Sign: Completed');
  await expect(pipeline.locator('.pipeline-step').filter({ hasText: 'Skipped' })).toHaveCount(3);
  await extractTab.click();
  await expect(banner).toHaveText('LATTICE RECOVERY SKIPPED');
  await expect(banner).toHaveClass('recovery-banner skipped');
  await expect(extract.getByText('No candidate to compare')).toBeVisible();
  await expect(extract.getByText('all signatures verify ✓')).toBeVisible();
  await expect(extract.locator('.key-compare')).toHaveCount(0);

  const scan = await new AxeBuilder({ page }).include('.hero-copy').include('.recovery-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await page.getByLabel('Signature Count').fill('3');
  await expect(summary).toContainText('Settings changed');
  await expect(banner).toBeHidden();
  await page.getByRole('button', { name: 'Run scenario' }).click();
  await expect(summary).toContainText('Signature verification did not pass. Lattice recovery skipped');
  await expect(pipeline).toContainText('Sign: No confirmed result');
  await extractTab.click();
  await expect(banner).toHaveText('LATTICE RECOVERY SKIPPED');
  await expect(extract.getByText('verification mismatch detected')).toBeVisible();
});
