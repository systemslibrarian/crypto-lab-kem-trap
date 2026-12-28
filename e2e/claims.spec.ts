import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/*
 * Research note for ePrint 2026/3152 (Tran, Hermelink, Mårtensson, Petri,
 * Zhang, Guo, Johansson; received 2026-12-01). Expected strings come from the
 * source: abstract — plaintext-checking oracles from side channels, template
 * (profiling) attacks, seven physical setups, masked and unmasked, cross-device
 * recalibration; body — STM32F415, pqm4 / mkm4, up to 2.2x fewer queries on
 * devices, masked cross-device full-key figures extrapolated, no remote attack.
 */
const here = dirname(fileURLToPath(import.meta.url));
const ID = 'pc-oracle-sidechannel';
const STANDARDIZED = /(ML-KEM|ML-DSA|FN-DSA|AES|X25519|P-256|P-384)/;
const NEGATED = /\bnot (?:a |an )?(?:mathematical |general )?(?:break|broken)\b/gi;

function breakWordingNearPrimitive(text: string): string[] {
  const cleaned = text.replace(NEGATED, 'NEGATED');
  const hits: string[] = [];
  for (const m of cleaned.matchAll(/\b(broken|break|breaks|insecure)\b/gi)) {
    const window = cleaned.slice(Math.max(0, m.index! - 80), m.index! + 80);
    if (STANDARDIZED.test(window)) hits.push(window);
  }
  return hits;
}
/** Per-load random key/ciphertext bytes (and their "byte N changed" labels) are masked. */
const normalise = (s: string) =>
  s.replace(/\s+/g, ' ').trim()
    .replace(/ byte \d+ changed\b/g, '').replace(/\s+/g, ' ')
    .replace(/(?:\b[0-9a-f]{2}\b ){3,}\b[0-9a-f]{2}\b/g, '<bytes>')
    .replace(/\b[0-9A-Fa-f]{8,}\b/g, '<hex>')
    .replace(/(?:\b[0-9A-F]{2}\b ){7}\b[0-9A-F]{2}\b/g, '<fingerprint>')
    .replace(/\b[0-9a-f]{6,}…/g, '<hex…>')
    .replace(/\b\d{8,}\b/g, '<num>')
    .replace(/\b6[34]-bit\b/g, '<6x>-bit');

async function noteText(page: Page) {
  await page.goto('./');
  const note = page.locator(`#${ID}`);
  await expect(note).toHaveCount(1);
  return (await note.evaluate((el) => el.textContent ?? '')).replace(/\s+/g, ' ');
}

test.describe('Side-channel PC-oracle note (ePrint 2026/3152)', () => {
  test('(a) source ID and official link', async ({ page }) => {
    const t = await noteText(page);
    expect(t).toContain('ePrint 2026/3152');
    expect(t).toContain('Tran, Hermelink, Mårtensson, Petri, Zhang, Guo and Johansson');
    await expect(page.locator(`#${ID} a`)).toHaveAttribute('href', 'https://eprint.iacr.org/2026/3152');
  });

  test('(b) date and classification', async ({ page }) => {
    const t = await noteText(page);
    expect(t).toContain('December 8, 2026 research update');
    expect(t).toContain('received December 1, 2026');
    expect(t).toContain('preprint · demonstrated under a physical leakage and profiling model');
  });

  test('(c) scope caveats: physical, profiled, not remote, not a break, distinct from the simulated caller', async ({ page }) => {
    const t = await noteText(page);
    for (const s of ['physical side channel', 'profiles a device of the same type', 'STM32F415', 'pqm4', 'mkm4', 'seven physical setups', 'extrapolated', 'not a remote attack', 'not a break of ML-KEM', 'distinct from the simulated caller feedback', 'does not reproduce']) {
      expect(t).toContain(s);
    }
    // It sits in the caller-oracle panel, not in the KyberSlash or comparison material.
    await expect(page.locator(`#oracle #${ID}`)).toHaveCount(1);
  });

  test('(d) no break/insecure wording next to a standardized primitive', async ({ page }) => {
    expect(breakWordingNearPrimitive(await noteText(page))).toEqual([]);
  });

  test('(e) lab outputs are unchanged apart from the note', async ({ page }) => {
    const baseline = JSON.parse(readFileSync(join(here, 'claims-baseline.json'), 'utf8'));
    await page.goto('./');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(800);
    const references = JSON.parse(readFileSync(join(here, '..', 'src', 'reading.json'), 'utf8')) as {
      label: string; citation: string; doi: string; note: string;
    }[];
    const reading = page.locator('#further-reading');
    await expect(reading).toBeVisible();
    expect(await reading.evaluate(el => el.closest('main, details, [hidden]'))).toBeNull();
    await expect(reading.locator('li')).toHaveCount(references.length);
    for (const [i, reference] of references.entries()) {
      const item = reading.locator('li').nth(i);
      await expect(item.locator('a')).toHaveAttribute('href', `https://doi.org/${reference.doi}`);
      await expect(item.locator('a')).toHaveText(`doi:${reference.doi}`);
      expect((await item.innerText()).replace(/\s+/g, ' ').trim()).toBe(
        `${reference.label}. ${reference.citation} doi:${reference.doi}. ${reference.note}`.replace(/\s+/g, ' ').trim(),
      );
    }
    // Related demos is generated after the reading list from src/related.json.
    const relatedLabs = JSON.parse(readFileSync(join(here, '..', 'src', 'related.json'), 'utf8')) as {
      id: string; title: string;
    }[];
    const related = page.locator('#further-reading + nav.related-demos');
    await expect(related).toBeVisible();
    expect(await related.evaluate(el => el.closest('main, details, [hidden]'))).toBeNull();
    await expect(related.locator('h2')).toHaveText('Related demos');
    await expect(related.locator('a')).toHaveText(relatedLabs.map(lab => lab.title));
    for (const [i, lab] of relatedLabs.entries()) {
      await expect(related.locator('a').nth(i)).toHaveAttribute('href', `https://systemslibrarian.github.io/crypto-lab-${lab.id}/`);
    }
    // The Challenge is an addition too: one link under the hero and one section after the exhibits.
    const added = page.locator('.cl-hero + .challenge-callout, main + #challenge');
    await expect(added).toHaveCount(2);
    await expect(added.first()).toHaveText('🎯 Challenge — write your own attack in Python and measure it →');
    // The exhibit strip of the shared page layout is an addition: one numbered link to each exhibit, then the Challenge.
    const strip = page.locator('main nav.exhibit-strip[aria-label="Exhibits"]');
    await expect(strip).toHaveCount(1);
    const targets = ['fo', 'callers', 'buffer', 'oracle', 'provenance', 'malformed', 'security-properties', 'challenge'];
    await expect(strip.locator('a.exhibit-strip-item')).toHaveCount(targets.length);
    for (const [i, id] of targets.entries()) {
      const link = strip.locator('a.exhibit-strip-item').nth(i);
      await expect(link).toHaveAttribute('href', `#${id}`);
      await expect(link.locator('.exhibit-strip-num')).toHaveText(String(i + 1).padStart(2, '0'));
      await expect(page.locator(`#${id}`)).toHaveCount(1);
    }
    await expect(strip.getByRole('link', { name: 'Challenge', exact: true })).toHaveAttribute('href', '#challenge');
    // Verify all added reading copy before comparing the original page snapshot.
    await strip.evaluate(el => el.remove());
    await related.evaluate(el => el.remove());
    await reading.evaluate(el => el.remove());
    await added.evaluateAll(nodes => nodes.forEach(node => node.remove()));
    const visible = String(await page.evaluate(`document.getElementById('${ID}')?.remove(), document.body.innerText`));
    // Hidden textContent is not compared: see textContentNote in the baseline.
    const quantumScope = 'A KEM (key-encapsulation mechanism) lets two parties agree on a shared secret key. Quantum computers exist. Even a fault-tolerant one can be too small for Q-Day, when it could break real RSA keys. ML-KEM-768 (FIPS 203) runs on ordinary computers.';
    expect(normalise(visible)).toContain(quantumScope);
    // Implicit rejection covers ciphertexts of the right length only; FIPS 203 §7.3 refuses any other length.
    const trapScope = 'Here is the trap. When a ciphertext has the right length but was changed on the way, the unscramble step — Decapsulation — does not report it. By design it still returns 32 random-looking bytes, just not the right ones. That is a security feature (it stops a whole class of attacks). A ciphertext of the wrong length is different: it is refused with an error, as Panel 3 shows after you press “Corrupt the length”. So two duties are left to the program that called the KEM: handle that error, and never take “I got 32 bytes” as proof that “we share the right key.” If it skips one of them, the guarantees are already gone.';
    expect(normalise(visible)).toContain(trapScope);
    const whyScope = 'Decaps returns 32 bytes for any ciphertext of the right length, by design, so a single';
    expect(normalise(visible)).toContain(whyScope);
    const priorCopy = normalise(visible).replace(quantumScope, 'A KEM (key-encapsulation mechanism) is how two parties agree on a shared secret key. One side scrambles a fresh secret under the other’s public key; the other side unscrambles it. ML-KEM-768 is the post-quantum KEM NIST standardized in FIPS 203.')
      .replace(trapScope, 'Here is the trap. The unscramble step — Decapsulation — never says “this ciphertext is bad.” By design it returns 32 random-looking bytes for ANY ciphertext, even a corrupted one. That is a security feature (it stops a whole class of attacks). But it means the KEM has quietly handed every remaining security decision to the program that called it. If that program assumes “I got 32 bytes” means “we share the right key,” the guarantees are already gone.')
      .replace(whyScope, 'Decaps returns 32 bytes for any ciphertext by design, so a single');
    expect(createHash('sha256').update(priorCopy).digest('hex')).toBe(baseline.sha256);
  });

  test('(f) README carries the same citation', () => {
    const readme = readFileSync(join(here, '..', 'README.md'), 'utf8');
    const line = readme.split('\n').find((l) => l.includes('ePrint 2026/3152'))!;
    expect(line).toContain('](https://eprint.iacr.org/2026/3152)');
    expect(line).toContain('preprint · demonstrated under a physical leakage and profiling model');
    expect(line).toContain('not a remote attack and not a break of ML-KEM');
    expect(line).toContain('does not reproduce');
    expect(breakWordingNearPrimitive(line)).toEqual([]);
    expect(readme).not.toMatch(/opencryptology\.org|utm_/);
    // KyberSlash text is untouched.
    expect(readme).toContain('[KyberSlash](https://eprint.iacr.org/2024/1049)');
  });
});
