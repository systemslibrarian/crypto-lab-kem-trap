import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Advanced',
  kit: 'kem-trap-python-kit.zip',
  reading: '#further-reading',
  readingItems: 1,
  define: 'def recover(oracle) -> bytes:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return "0" * 16', says: /as 16 bytes \(type bytes\), not as text/ },
    { body: 'return bytes(15)', says: /exactly 16 bytes, but it returned 15/ },
    { body: 'oracle.connect("text")', says: /oracle\.connect\(ciphertext\) needs one value of type bytes/ },
    { body: 'oracle.connect(bytes(2049))', says: /at most 2048 bytes, but you sent 2049/ },
    { body: '[oracle.replace_alice(b"") for _ in range(2)]', says: /works only once/ },
    { body: '[oracle.connect(b"") for _ in range(9)]', says: /allows 8 oracle calls/ },
  ],
};

/** A copy of the solution with one line changed. It must really be a change. */
function change(source: string, before: string, after: string): string {
  if (source.split(before).length !== 2) throw new Error(`the control cannot be made: the solution does not contain once: ${before}`);
  return source.replace(before, after);
}

const SOLUTION = program('solutions/broken_caller.py');

/**
 * The control flips a bit of Alice's ciphertext and keeps its length. Then Decaps returns J(z‖c),
 * a value that depends on a secret of 32 bytes, so the program opens the note with a wrong key.
 * It is right with 1 chance in 2^128 per game.
 */
const EXERCISES = [
  {
    id: 'kem-broken-caller',
    starter: program('starters/broken_caller.py'),
    solution: SOLUTION,
    control: change(SOLUTION, 'changed = alice[:-1]', 'changed = bytes([alice[0] ^ 1]) + alice[1:]'),
    controlSays: 'Implicit rejection hid the key',
  },
];

test.describe('Python Challenge, this lab', () => {
  test.describe.configure({ timeout: 180_000 });

  /**
   * The second exercise is the SAFE caller. Its worked program is the solution of the first
   * exercise, unchanged, and it is meant to lose: Bob sends no note, and a guess is right with
   * 1 chance in 2^128. The shared loop below expects every listed solution to win.
   */
  test('kem-safe-caller: the first solution wins no game against the SAFE caller, and the panel says why', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption('kem-safe-caller');
    await expect(page.locator('#student-code')).toHaveValue(FIRST.starter);
    expect(await wins(page, FIRST.starter)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Bob used the secret that he shares with Alice');
    expect(await wins(page, FIRST.control)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('The SAFE caller sent no note');
    expect(await wins(page, SOLUTION)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('The SAFE caller sent no note');
    await expect(page.locator('#student-trial')).toContainText('handshake failed');
    await expect(page.locator('#student-success')).toHaveText(/^0/);

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(SOLUTION);
    await expect(page.locator('#student-reference-values')).toContainText('No fresh game is won: 0% success.');
  });

  test('without a session of your own first, or with an ordinary session in Alice’s place, no game is won', async ({ page }) => {
    await page.goto('./#challenge');
    expect(await wins(page, change(SOLUTION, '    oracle.connect(mine["ciphertext"])\n', ''))).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('That was not the key Bob used');
    // The program reads the note here, but Decaps took its ciphertext. The second win rule stops it.
    expect(await wins(page, change(SOLUTION, 'changed = alice[:-1]', 'changed = mine["ciphertext"]'))).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Read, but not through the dropped return code');
  });

  /** Distance in pixels from the bottom of the sticky site header to the top of the panel. */
  const belowHeader = (page: Page): Promise<number> => page.evaluate(() =>
    document.querySelector('#challenge')!.getBoundingClientRect().top
      - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom);

  test('the panel arrives late, and every Challenge link shows its title below the site header', async ({ page, context }) => {
    // As on a slow connection: the page must scroll after the panel has its height.
    await context.route('**/student-challenge-*.js', async (route) => {
      await new Promise((resolve) => { setTimeout(resolve, 700); });
      await route.continue();
    });
    const requested: string[] = [];
    page.on('request', (request) => { requested.push(request.url()); });
    await page.goto('.');
    await expect(page.locator('#security-properties')).toBeAttached();
    await page.waitForTimeout(500);
    expect(requested.filter((url) => url.includes('student-challenge-'))).toEqual([]);

    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#student-code')).toBeVisible();
    await expect.poll(() => belowHeader(page)).toBeLessThan(40);
    expect(await belowHeader(page)).toBeGreaterThanOrEqual(0);
    await page.locator('#student-share').click();
    const shareLink = await page.locator('#student-share-link').inputValue();

    for (const url of ['./#challenge', shareLink]) {
      const other = await context.newPage();
      await other.goto(url);
      await expect(other.locator('#student-code')).toBeVisible();
      await expect.poll(() => belowHeader(other)).toBeLessThan(40);
      expect(await belowHeader(other)).toBeGreaterThanOrEqual(0);
      await other.close();
    }
  });

  test('the panel loads when a reader scrolls to it, and does not pull the page back later', async ({ page }) => {
    await page.goto('.');
    await expect(page.locator('#student-code')).toHaveCount(0);
    await page.locator('#further-reading').scrollIntoViewIfNeeded();
    await expect(page.locator('#student-code')).toBeAttached();
    await page.locator('#student-code').fill('# my own program');
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    // Both waits run on the page's own clock, so the click has been handled before the reader moves on.
    await page.evaluate(() => new Promise((resolve) => { setTimeout(resolve, 300); }));
    await page.evaluate(() => new Promise((resolve) => { scrollTo(0, 0); setTimeout(resolve, 300); }));
    expect(await page.evaluate(() => scrollY)).toBe(0);
    // The lab's own controls write their scenario into the address. The program stays.
    await page.getByRole('button', { name: 'Flip a random bit' }).click();
    await expect(page).toHaveURL(/#m=flip\./);
    await expect(page.locator('#student-code')).toHaveValue('# my own program');
  });

  test('a Challenge link keeps its address, and a scenario link can still be copied', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.goto('.');
    await expect(page).toHaveURL(/#m=valid&r=garbage$/);
    await page.goto('about:blank');
    await page.goto('./#challenge');
    await expect(page.locator('#student-code')).toBeVisible();
    await expect(page).toHaveURL(/#challenge$/);
    await page.getByRole('button', { name: 'Copy scenario link' }).click();
    await expect(page.locator('.copy-status')).toHaveText('Link copied.');
    expect(await page.evaluate(() => navigator.clipboard.readText())).toMatch(/#m=valid&r=garbage$/);
  });

  test('when the panel itself cannot be loaded, the page says so', async ({ page }) => {
    await page.route('**/student-challenge-*.js', (route) => route.abort());
    await page.goto('.');
    await expect(page.locator('#challenge').getByRole('alert')).toHaveCount(0);
    await page.goto('./#challenge');
    await expect(page.locator('#challenge').getByRole('alert')).toHaveText(
      'The Challenge could not be loaded. Check your connection, then reload this page.',
    );
    await expect(page.locator('#challenge').getByRole('alert')).toBeInViewport();
  });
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
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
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

test('a reader who lands below the Challenge still gets its panel', async ({ page }) => {
  // On a phone the reading list alone is taller than the screen, so the end of the page is well past the
  // Challenge. An observer reports only changes, so one that watched the Challenge alone stayed silent here.
  await page.setViewportSize({ width: 390, height: 600 });
  await page.goto('.');
  await expect(page.locator('.scripture-footer')).toBeAttached();
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#student-code')).toHaveCount(0);
  const below = await page.evaluate(() => {
    document.querySelector('.scripture-footer')!.scrollIntoView({ block: 'end', behavior: 'instant' });
    return -document.querySelector('#challenge')!.getBoundingClientRect().bottom;
  });
  expect(below, 'the jump lands farther below the Challenge than its loading margin').toBeGreaterThan(600);
  await expect(page.locator('#student-code')).toHaveCount(1, { timeout: 60_000 });
});
