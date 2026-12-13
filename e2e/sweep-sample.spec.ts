import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('a repeated sweep reports only its sampled range and retires the previous dot', async ({ page }) => {
  await page.addInitScript(() => {
    class ClassroomWorker extends EventTarget {
      postMessage(request: { sweepId?: number; levels?: number[]; trials?: number }): void {
        if (!request.levels) return;
        const { levels, trials, sweepId } = request;
        document.addEventListener('classroom-sweep-sample', (event) => {
          const qualifying = (event as CustomEvent<boolean>).detail;
          for (const [index, bits] of levels.entries()) {
            this.dispatchEvent(new MessageEvent('message', {
              data: { sweepId, probe: { bits, trials, recovered: index === 0 ? (qualifying ? 2 : 1) : 0, elapsedMs: 1 } },
            }));
          }
          this.dispatchEvent(new MessageEvent('message', { data: { sweepId, done: true } }));
        }, { once: true });
      }
      terminate(): void {}
    }
    Object.defineProperty(window, 'Worker', { value: ClassroomWorker });
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');

  const button = page.getByRole('button', { name: 'Measure this column' });
  const verdict = page.locator('[data-sweep-verdict]');
  const dots = page.locator('.measured-dot');
  const rows = page.locator('.sweep-row');
  const finish = (qualifying: boolean) => page.evaluate((detail) => {
    document.dispatchEvent(new CustomEvent('classroom-sweep-sample', { detail }));
  }, qualifying);

  await button.press('Enter');
  await finish(true);
  await expect(rows.first()).toContainText('2 / 3');
  await expect(rows.first()).toContainText('67%');
  await expect(verdict).toContainText('lowest tested leak size that reached 50% in this sample');
  await expect(dots).toHaveCount(1);

  await button.press('Enter');
  await expect(dots).toHaveCount(0);
  const count = page.getByLabel('Signature Count');
  await count.fill('13');
  await finish(false);
  await expect(page.locator('.feasibility-plot-wrap')).toHaveAccessibleName(/across 13 signatures/);
  await expect(verdict).toHaveCount(0);

  await count.fill('12');
  await expect(rows.first()).toContainText('1 / 3');
  await expect(rows.first()).toContainText('33%');
  await expect(verdict).toContainText('This sample did not locate a 50% boundary');
  await expect(verdict).toContainText('leaves untested leak sizes and the underlying recovery probabilities unresolved');
  await expect(dots).toHaveCount(0);
  const scan = await new AxeBuilder({ page }).include('.feasibility-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
