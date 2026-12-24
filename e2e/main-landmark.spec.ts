import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the lesson exposes one main landmark and distinguishes its jump links', async ({ page }) => {
  await page.addInitScript(() => {
    class IdleWorker extends EventTarget {
      postMessage(): void {}
      terminate(): void {}
    }
    Object.defineProperty(window, 'Worker', { value: IdleWorker });
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  await expect(page.locator('.dashboard-grid')).toBeAttached();
  await expect(page.getByRole('main')).toHaveCount(1);
  await page.getByRole('link', { name: 'Skip to main content', exact: true }).press('Enter');
  await expect(page.locator('#main')).toBeFocused();
  await page.getByRole('link', { name: 'Skip to the lesson panels', exact: true }).press('Enter');
  await expect(page.locator('#main-content')).toBeFocused();
  const result = await new AxeBuilder({ page })
    .withRules(['landmark-one-main', 'landmark-main-is-top-level', 'landmark-no-duplicate-main'])
    .analyze();
  expect(result.violations).toEqual([]);
});
