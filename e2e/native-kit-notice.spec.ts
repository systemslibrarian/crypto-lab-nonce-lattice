import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { addNativeKitNotice } from '../src/native-kit-notice';

test('the native kit notice precedes and describes its download links', async ({ page }) => {
  await page.setContent(`<!doctype html><html lang="en"><head><title>Native kit</title></head>
    <body><main id="challenge">
    <p id="existing-help">Existing guide.</p>
    <p id="student-python-kit"><a href="nonce-lattice-python-kit.zip" aria-describedby="existing-help">Download the Python kit</a></p>
    <p id="student-python-fallback"><a href="nonce-lattice-python-kit.zip">Take-home Python kit</a></p>
    </main></body></html>`);
  await page.locator('#challenge').evaluate(addNativeKitNotice);

  const notice = page.locator('#student-native-kit-notice');
  const download = page.getByRole('link', { name: 'Download the Python kit' });
  const fallback = page.getByRole('link', { name: 'Take-home Python kit' });
  await expect(notice).toBeVisible();
  await expect(notice).toContainText('Run only your own or trusted Python files');
  await expect(page.locator('#student-native-kit-notice + #student-python-kit')).toBeVisible();
  await expect(download).toHaveAccessibleDescription(/Existing guide.*local account’s permissions/);
  await expect(fallback).toHaveAccessibleDescription(/local account’s permissions/);
  expect((await new AxeBuilder({ page }).include('#challenge')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations).toEqual([]);
});
