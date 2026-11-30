import { createHash } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('text bytes stay visible and Copy retains keyboard focus', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const message = '\nabc';

  await page.locator('#intro-input').fill(message);
  await expect(page.locator('#intro-input')).toHaveValue(message);

  for (const tab of ['streebog', 'kupyna', 'anchors', 'sm3']) {
    await page.locator(`#tab-${tab}`).click();
    const input = page.locator(`#${tab}-input`);
    await input.fill(message);
    await expect(input).toHaveValue(message);
  }

  const digest = createHash('sm3').update(message).digest('hex');
  const copy = page.locator('#panel-sm3 button[data-copy-key]').first();
  await expect(copy).toHaveAttribute('data-copy-value', digest);
  await copy.focus();
  await page.keyboard.press('Enter');
  await expect(copy).toHaveText('Copied');
  await expect(copy).toBeFocused();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(digest);
  await expect(copy).toHaveText('Copy');
  await expect(copy).toBeFocused();

  const results = await new AxeBuilder({ page })
    .include('#panel-sm3')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(results.violations).toEqual([]);

  await page.locator('#sm3-mode').selectOption('hex');
  await expect(page.locator('#sm3-input')).toHaveValue(message);
  await expect(copy).toHaveCount(0);
  await page.locator('#sm3-input').fill('61 62 63');
  await expect(copy).toHaveAttribute('data-copy-value', createHash('sm3').update('abc').digest('hex'));

  await page.locator('#tab-kupyna').click();
  await expect(page.locator('#kupyna-input')).toHaveValue(message);
  await expect(page.locator('#panel-kupyna')).toContainText('8 to 512 bits');
  await page.locator('#tab-decision').click();
  await expect(page.locator('#panel-decision')).toContainText('KS issued 2018');
  await expect(page.locator('.badge-verified')).toContainText('19/19 selected known-answer checks passed');
});
