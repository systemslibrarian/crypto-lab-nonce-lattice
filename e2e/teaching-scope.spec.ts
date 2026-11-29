import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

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
  await page.getByLabel('Leak Size (bits)').fill('5');
  await expect(page.locator('.feasibility-plot-wrap')).toHaveAccessibleName(/5 leaked bits/);
  await expect(page.locator('.recovery-banner')).toHaveCount(0);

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
