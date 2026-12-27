import './style.css';
import { watchChallenge } from './challenge-link.ts';
import { buildLab } from './ui/lab.ts';
import { el } from './ui/dom.ts';

const app = document.getElementById('app');
if (!app) throw new Error('missing #app mount point');

// The standardized hero: short-name <h1> + spec subtitle + one-sentence
// description on the left; the "Why it matters" box to the side.
const hero = el('header', { class: 'cl-hero' }, [
  el('div', { class: 'cl-hero-main' }, [
    el('h1', { class: 'cl-hero-title', text: 'KEM Trap' }),
    el('p', { class: 'cl-hero-sub', text: 'Decapsulation failure semantics · FIPS 203 · NIST SP 800-227' }),
    el('p', {
      class: 'cl-hero-desc',
      text: 'Runs real ML-KEM-768 decapsulation on ciphertexts you tamper with, then shows a correctly-implemented KEM destroyed by the code that calls it.',
    }),
  ]),
  el('aside', { class: 'cl-hero-why', 'aria-label': 'Why it matters' }, [
    el('span', { class: 'cl-hero-why-label', text: 'WHY IT MATTERS' }),
    el('p', {
      class: 'cl-hero-why-text',
      text: 'Post-quantum KEMs are shipping into TLS, SSH, and messaging now. Decaps returns 32 bytes for any ciphertext of the right length, by design, so a single mishandled return value turns a primitive with no known attack into a silently broken system.',
    }),
  ]),
]);

// index.html already holds what comes after the hero: the link to the Challenge and the
// plain-language introduction. As static text they cost no script (see bundle-budget.mjs).
app.prepend(hero);
buildLab(app);

// After the exhibits, so that a Challenge link scrolls on a page that has its final height.
watchChallenge(document.getElementById('challenge')!);
