// Fail the build if the shipped JavaScript grows past its budget. Protects the
// small-bundle win rather than just achieving it once. Runs after `vite build`.
//
// The 28 kB are for the first paint: the index entry, the only script that the page loads by
// itself. The Challenge arrives later in files of its own (its panel with its styles near the
// end of the page, then the Python loader on the first Run), so each of them has its own limit.
import { readdirSync, readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { join } from 'node:path';

// Envelopes, in kB (gzipped). Keep in sync with the README's Performance section.
const BUDGET_JS_GZIP_KB = 28;
const BUDGETS = [
  { name: 'JS', file: /^index-.*\.js$/, kb: BUDGET_JS_GZIP_KB },
  { name: 'late Challenge panel', file: /^student-challenge-.*\.js$/, kb: 32 },
  { name: 'late Python loader', file: /^runtime-.*\.js$/, kb: 10 },
];

const assetsDir = join('dist', 'assets');
let files;
try {
  files = readdirSync(assetsDir).filter((f) => f.endsWith('.js'));
} catch {
  console.error(`bundle-budget: ${assetsDir} not found — run \`npm run build\` first.`);
  process.exit(1);
}

let failed = false;
const fail = (message) => {
  failed = true;
  console.error(`bundle-budget: FAIL — ${message}`);
};

for (const { name, file, kb: budget } of BUDGETS) {
  const own = files.filter((f) => file.test(f));
  if (own.length !== 1) {
    fail(`${name}: expected one file, found ${own.length}.`);
    continue;
  }
  const kb = gzipSync(readFileSync(join(assetsDir, own[0]))).length / 1024;
  const pretty = kb.toFixed(2);
  if (kb > budget) fail(`${name} is ${pretty} kB gzip, over the ${budget} kB budget.`);
  else console.log(`bundle-budget: OK — ${name} is ${pretty} kB gzip (budget ${budget} kB).`);
}

// A file that no budget names would escape the check, and so would a script that the page
// loads next to the entry.
for (const f of files) {
  if (!BUDGETS.some(({ file }) => file.test(f))) fail(`${f} belongs to no budget.`);
}
const loaded = [...readFileSync(join('dist', 'index.html'), 'utf8').matchAll(/assets\/([^"']+\.js)/g)].map((m) => m[1]);
if (loaded.length !== 1 || !BUDGETS[0].file.test(loaded[0])) {
  fail(`the page must load the index entry only, but it loads: ${loaded.join(', ') || 'nothing'}.`);
}
const imported = files.filter((f) => /^index-/.test(f)).flatMap((f) =>
  [...readFileSync(join(assetsDir, f), 'utf8').matchAll(/(?:from|import)\s*["'`]\.\/([^"'`]+)["'`]/g)].map((m) => m[1]));
if (imported.length > 0) fail(`the index entry also loads ${imported.join(', ')} at once.`);

process.exit(failed ? 1 : 0);
