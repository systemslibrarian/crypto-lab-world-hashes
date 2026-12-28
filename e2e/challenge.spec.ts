import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Build',
  level: 'Intermediate',
  kit: 'world-hashes-python-kit.zip',
  reading: '#further-reading',
  readingItems: 5,
  define: 'def build_input(oracle) -> tuple[bytes, bytes]:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return 7', says: /must return two inputs, for example return input_a, input_b, but it returned a number/ },
    { body: 'return b"one", "two"', says: /Input B must be bytes, but it is text/ },
    { body: 'return oracle.hash(oracle.info()["label"])', says: /oracle\.hash needs a list of inputs/ },
    { body: 'return oracle.info("please")', says: /info\(\) with nothing between the parentheses/ },
    { body: 'return oracle.hash([b"x" * 33])', says: /at most 32 bytes/ },
    { body: 'return oracle.hash([b"x"] * 1001)', says: /takes at most 1,000 inputs, but this list has 1,001/ },
    { body: 'return [oracle.hash([b"x"] * 1000) for _ in range(21)]', says: /Over budget: this game allows 20000 queries in total/ },
    { body: 'return [oracle.hash([b"x"]) for _ in range(201)]', says: /One game allows 200 calls of oracle\.hash/ },
    { body: 'return [oracle.info() for _ in range(9)]', says: /at most 8 calls/ },
  ],
};

/**
 * The control is the solution without its key idea: it remembers only the first truncated digest,
 * so it searches for a second input that matches ONE fixed input. Neither program is certain, so
 * the expectations come from theory, with every truncated digest equally likely (N = 2^24):
 *  - the solution loses a game only when 20,000 inputs hold no match, 1 game in 151,006, so ten
 *    wins out of ten fail about once in 15,000 batches;
 *  - the control wins a game with chance 1 - (1 - 1/N)^19,999, 1 game in 839. It may win one of
 *    ten games (1.2% of batches); two or more wins happen once in 16,000 batches.
 */
const solution = program('solutions/sm3_collision.py');
const EXERCISES: { id: string; starter: string; solution: string; control: string; controlSays: string; controlAtMost?: number }[] = [
  {
    id: 'sm3-collision',
    starter: program('starters/sm3_collision.py'),
    solution,
    control: solution.replace('            seen[digest] = message', '            seen = seen or {digest: message}'),
    controlSays: 'Two of your inputs do match',
    controlAtMost: 1,
  },
];

test('the quick reference names the return type of this exercise', async ({ page }) => {
  await page.goto('./#challenge');
  await page.locator('#student-python-reference summary').click();
  const reference = page.locator('#student-python-reference ul');
  await expect(reference).toContainText('build_input(oracle) returns two inputs as bytes, for example return input_a, input_b');
  for (const wrongHere of ['serialized bytes', "'x1'", 'byte format on the card']) await expect(reference).not.toContainText(wrongHere);
});

test('a program and its result survive other tabs, a redrawn page and a composed character', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('.');
  await page.locator('#tab-challenge').click();
  await expect(page).toHaveURL(/#challenge$/);
  await page.locator('#student-code').fill(`${solution}\n# my own line\n`);
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
  const result = await page.locator('#student-trial').innerText();

  // Another tab takes #challenge out of the address, and the panel is hidden there.
  await page.locator('#tab-break').click();
  await expect(page).toHaveURL(/crypto-lab-world-hashes\/$/);
  await expect(page.locator('#challenge')).toBeHidden();
  // Typing in the exhibit above the tabs draws the whole page again.
  await page.locator('#intro-input').fill('redrawn');
  await page.locator('.challenge-callout a').click();
  await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
  await page.locator('#intro-input').fill('redrawn while the Challenge is open');
  await expect(page.locator('#student-code')).toHaveValue(/# my own line\n$/);
  expect(await page.locator('#student-trial').innerText()).toBe(result);

  // A character composed with an input method (for example Chinese) must not draw the page again:
  // that would move the editor and end the typing. A mark on the tab list shows whether it did.
  await page.locator('#student-code').focus();
  await page.evaluate(() => {
    document.querySelector('.tabs')!.setAttribute('data-mark', 'kept');
    document.querySelector('#student-code')!.dispatchEvent(new CompositionEvent('compositionend', { bubbles: true }));
  });
  await expect(page.locator('.tabs')).toHaveAttribute('data-mark', 'kept');
  await expect(page.locator('#student-code')).toBeFocused();
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBeLessThanOrEqual(exercise.controlAtMost ?? 0);
      // A control allowed one lucky win may show that win as its last game.
      if (await page.locator('#student-trial-icon').getAttribute('data-result') !== 'met') {
        await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      }
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
