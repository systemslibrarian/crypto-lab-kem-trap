// The interactive lab. The attack panels run against the real ML-KEM-768 primitive
// and the real verifier; the learner's actions (flipping a bit, corrupting the
// length, choosing what sits in a stale buffer) cause the genuine crypto to
// produce a genuinely wrong outcome. A separate, labelled byte-comparison
// illustration shows a bug reported in a different ML-KEM-1024 implementation.

import {
  brokenReceiver,
  provenanceCheck,
  safeReceiver,
  senderHello,
  verboseOracleProfile,
  type FfiBuffer,
  type SenderHello,
} from '../kem/callers.ts';
import { isChallengeLink } from '../challenge-link.ts';
import { decapsulateTraced } from '../kem/fo-transform.ts';
import { coinToKey, malBindKCt, malBindKPk, type MalBindKCt, type MalBindKPk } from '../kem/malformed.ts';
import { compareCiphertexts } from './comparison-model.ts';
import { securityMatrix } from './security-matrix.ts';
import { keygen, PARAMS } from '../kem/mlkem.ts';
import type { MlKemKeyPair } from '../kem/types.ts';
import { byteDiffCount } from '../kem/util.ts';
import {
  button,
  byteView,
  clear,
  cryptoResultBadge,
  el,
  panel,
  scopeNote,
  verdictBadge,
} from './dom.ts';

type Mutation =
  | { kind: 'none' }
  | { kind: 'bitflip'; index: number; bit: number }
  | { kind: 'truncate'; drop: number };

interface LabState {
  bob: MlKemKeyPair;
  carol: MlKemKeyPair;
  message: Uint8Array;
  hello: SenderHello;
  mutation: Mutation;
  residentKind: 'garbage' | 'previous';
  previousSecret: Uint8Array;
}

const subscribers: Array<() => void> = [];
function notify(): void {
  writeScenario();
  for (const fn of subscribers) fn();
}

// ── Shareable scenario state (URL permalink) ─────────────────────────────────
// The mutation and resident-buffer mode are serialized into the URL hash so a
// specific teaching scenario can be linked and replayed. Keys stay random (not
// in the URL); only the reproducible knobs are encoded.
function encodeScenario(): string {
  const mu = state.mutation;
  const m =
    mu.kind === 'bitflip'
      ? `flip.${mu.index}.${mu.bit}`
      : mu.kind === 'truncate'
        ? `trunc.${mu.drop}`
        : 'valid';
  return `m=${m}&r=${state.residentKind}`;
}

function writeScenario(): void {
  try {
    history.replaceState(null, '', `${location.pathname}${location.search}#${encodeScenario()}`);
  } catch {
    /* history may be unavailable in some embeddings — the lab still works. */
  }
}

function applyScenarioFromUrl(): void {
  const hash = location.hash.replace(/^#/, '');
  if (!hash) return;
  const params = new URLSearchParams(hash);
  const m = params.get('m');
  if (m === 'valid') {
    state.mutation = { kind: 'none' };
  } else if (m?.startsWith('flip.')) {
    const [, i, b] = m.split('.');
    const index = Number(i);
    const bit = Number(b);
    if (Number.isInteger(index) && index >= 0 && index < PARAMS.ciphertext && Number.isInteger(bit) && bit >= 0 && bit < 8) {
      state.mutation = { kind: 'bitflip', index, bit };
    }
  } else if (m?.startsWith('trunc.')) {
    const drop = Number(m.split('.')[1]);
    if (Number.isInteger(drop) && drop >= 1 && drop < PARAMS.ciphertext) {
      state.mutation = { kind: 'truncate', drop };
    }
  }
  const r = params.get('r');
  if (r === 'garbage' || r === 'previous') state.residentKind = r;
}

// A single screen-reader announcer. Every panel re-renders on a change, but only
// this one live region speaks — so one bit-flip produces one concise sentence
// about the downstream consequence, not a dozen competing announcements.
let announcer: HTMLElement | null = null;
function announce(): void {
  if (announcer) announcer.textContent = stateSummary();
}

function freshState(): LabState {
  const bob = keygen();
  const carol = keygen();
  const message = crypto.getRandomValues(new Uint8Array(PARAMS.message));
  const prev = senderHello(keygen().publicKey); // a "previous" session's secret
  return {
    bob,
    carol,
    message,
    hello: senderHello(bob.publicKey, message),
    mutation: { kind: 'none' },
    residentKind: 'garbage',
    previousSecret: prev.sharedSecret,
  };
}

let state = freshState();
applyScenarioFromUrl(); // restore a linked scenario, if any

function currentCiphertext(): Uint8Array {
  const base = state.hello.ciphertext;
  switch (state.mutation.kind) {
    case 'none':
      return base;
    case 'bitflip': {
      const c = base.slice();
      c[state.mutation.index] ^= 1 << state.mutation.bit;
      return c;
    }
    case 'truncate':
      return base.slice(0, base.length - state.mutation.drop);
  }
}

function isWellFormed(c: Uint8Array): boolean {
  return c.length === PARAMS.ciphertext;
}

function mutationLabel(): string {
  switch (state.mutation.kind) {
    case 'none':
      return 'valid ciphertext (untouched)';
    case 'bitflip':
      return `1 bit flipped at byte ${state.mutation.index}`;
    case 'truncate':
      return `length corrupted (${state.mutation.drop} bytes dropped → ${PARAMS.ciphertext - state.mutation.drop} of ${PARAMS.ciphertext})`;
  }
}

// One concise sentence describing the current state and its downstream
// consequence, for the screen-reader announcer. Runs the real crypto so the
// narration is never out of sync with the panels.
function stateSummary(): string {
  const c = currentCiphertext();
  const base = `Ciphertext: ${mutationLabel()}.`;
  if (!isWellFormed(c)) {
    return `${base} Decaps rejects the malformed length, rc not zero. SAFE caller rejects. BROKEN caller alarms — it keys the session on resident buffer bytes.`;
  }
  const trace = decapsulateTraced(c, state.bob.secretKey);
  if (!trace.implicitReject) {
    return `${base} FO re-encryption matches; Decaps returns the agreed secret. SAFE caller accepts. BROKEN caller accepts — only by luck, it never confirmed.`;
  }
  return `${base} FO re-encryption fails; Decaps silently returns the implicit-rejection secret K-bar. SAFE caller rejects via the confirmation MAC. BROKEN caller alarms — it keys the session on K-bar.`;
}

// ── Shared mutation controls: the break-it-yourself surface ──────────────────
function mutationControls(): HTMLElement {
  // Visible, but NOT a live region — the announcer (buildLab) owns SR narration.
  const status = el('p', { class: 'mutation-status' });
  const paint = () => {
    status.textContent = `Current ciphertext: ${mutationLabel()}.`;
  };
  subscribers.push(paint);
  paint();

  const flip = button('Flip a random bit', () => {
    state.mutation = {
      kind: 'bitflip',
      index: Math.floor(Math.random() * PARAMS.ciphertext),
      bit: Math.floor(Math.random() * 8),
    };
    notify();
  }, 'btn-accent');
  const corrupt = button('Corrupt the length', () => {
    state.mutation = { kind: 'truncate', drop: 1 };
    notify();
  });
  const reset = button('Reset to a valid ciphertext', () => {
    state.mutation = { kind: 'none' };
    notify();
  });
  const regen = button('Generate fresh keys', () => {
    state = freshState();
    notify();
  });

  // Named presets — reproducible scenarios a teacher can jump to or link.
  const presetValid = button('Valid', () => {
    state.mutation = { kind: 'none' };
    notify();
  });
  const presetFlip = button('Single bit flip', () => {
    state.mutation = { kind: 'bitflip', index: 512, bit: 3 };
    notify();
  });
  const presetTrunc = button('Length corruption', () => {
    state.mutation = { kind: 'truncate', drop: 1 };
    notify();
  });

  const copyStatus = el('span', { class: 'copy-status', role: 'status', 'aria-live': 'polite' });
  const copyLink = button('Copy scenario link', () => {
    writeScenario(); // the address can hold #challenge
    const link = location.href;
    const done = () => {
      copyStatus.textContent = 'Link copied.';
      setTimeout(() => (copyStatus.textContent = ''), 2500);
    };
    try {
      navigator.clipboard?.writeText(link).then(done, done);
    } catch {
      done();
    }
  });

  return el('div', { class: 'controls', role: 'group', 'aria-label': 'Tamper with the ciphertext' }, [
    el('div', { class: 'control-row' }, [flip, corrupt, reset, regen]),
    el('div', { class: 'control-row control-presets' }, [
      el('span', { class: 'toggle-label', text: 'Presets:' }),
      presetValid,
      presetFlip,
      presetTrunc,
      copyLink,
      copyStatus,
    ]),
    status,
  ]);
}

// ── Panel 1: headline mechanism — the FO branch, shown step by step ──────────
function foPanel(): HTMLElement {
  const p = panel(
    'fo',
    '1 · The Fujisaki–Okamoto branch (the headline mechanism)',
    'Decapsulation does not check a MAC and return “fail”. It decrypts your ciphertext, re-encrypts what it got, and compares. If they differ it does not error — it returns J(z‖c), a per-key pseudorandom secret. Watch the branch decide.',
  );

  const stepWrap = el('div', { class: 'fo-steps' });
  const stepControls = el('div', { class: 'control-row' });
  const body = el('div');
  p.append(stepControls, body, stepWrap);

  const TOTAL = 6; // number of steps in the branch
  let revealed = 1; // how many are currently shown (progressive reveal)

  const rebuildControls = (truncated: boolean) => {
    clear(stepControls);
    if (truncated) return; // no branch to step through on a malformed length
    const atEnd = revealed >= TOTAL;
    stepControls.append(
      button(
        atEnd ? 'Replay from the start' : `Reveal next step  (${revealed} of ${TOTAL})`,
        () => {
          revealed = atEnd ? 1 : revealed + 1;
          render();
        },
        'btn-accent',
      ),
      button('Reveal whole branch', () => {
        revealed = TOTAL;
        render();
      }),
    );
  };

  const render = () => {
    clear(body);
    clear(stepWrap);
    const c = currentCiphertext();

    if (!isWellFormed(c)) {
      rebuildControls(true);
      body.append(
        el('div', { class: 'callout callout-reject' }, [
          el('span', { class: 'callout-icon', 'aria-hidden': 'true', text: '⊘' }),
          el('p', {
            text: `This ciphertext is ${c.length} bytes, not ${PARAMS.ciphertext}. Decaps rejects it at the length check (rc≠0) before the FO branch ever runs. The interesting failure now lives at the caller — see Panel 3.`,
          }),
        ]),
      );
      return;
    }

    const trace = decapsulateTraced(c, state.bob.secretKey);
    const cDiff = byteDiffCount(c, state.hello.ciphertext);
    // Centre the ciphertext views on the exact byte the learner flipped so the
    // cause is visible, not scrolled off in a first-32 window.
    const flipIdx = state.mutation.kind === 'bitflip' ? state.mutation.index : undefined;
    const cView =
      flipIdx !== undefined
        ? byteView('ciphertext c', c, { diffAgainst: state.hello.ciphertext, center: flipIdx, limit: 24 })
        : byteView('ciphertext c', c, { diffAgainst: state.hello.ciphertext, limit: 32 });
    const cPrimeView =
      flipIdx !== undefined
        ? byteView('re-encryption c′', trace.reencrypted, { diffAgainst: c, center: flipIdx, limit: 24 })
        : byteView('re-encryption c′', trace.reencrypted, { diffAgainst: c, limit: 32 });

    const steps: Array<{ t: string; body: HTMLElement }> = [
      {
        t: `Receive c${cDiff ? ` — ${cDiff} byte(s) differ from the original` : ''}`,
        body: cView,
      },
      {
        t: 'Decrypt: m′ = K-PKE.Decrypt(dkPKE, c)',
        body: byteView('recovered message m′', trace.mPrime, { diffAgainst: state.message }),
      },
      {
        t: 'Re-encrypt: c′ = K-PKE.Encrypt(ek, m′, G(m′‖H(ek)))',
        body: cPrimeView,
      },
      {
        t: trace.ciphertextsMatch ? 'Compare: c′ == c  ✓' : 'Compare: c′ ≠ c  ✗',
        body: el('p', {
          class: trace.ciphertextsMatch ? 'compare compare-eq' : 'compare compare-ne',
          text: trace.ciphertextsMatch
            ? 'The re-encryption reproduces the ciphertext exactly. The FO check passes.'
            : `The re-encryption does not match (${byteDiffCount(c, trace.reencrypted)} of ${PARAMS.ciphertext} bytes differ). The FO check fails — but Decaps still will not error.`,
        }),
      },
      {
        t: trace.implicitReject ? 'Branch: return K̄ = J(z‖c) (implicit rejection)' : 'Branch: return K̂ (the real secret)',
        body: el('div', { class: 'branch' }, [
          candidate('K̂  (real secret)', trace.kHat, !trace.implicitReject),
          candidate('K̄ = J(z‖c)  (implicit-rejection secret)', trace.kBar, trace.implicitReject),
        ]),
      },
      {
        t: 'Return: exactly 32 bytes — either way',
        body: el('div', {}, [
          byteView('shared secret Decaps returns', trace.sharedSecret),
          el('p', {
            class: 'note',
            text: trace.implicitReject
              ? 'No exception. No error code from the branch. The caller receives 32 clean bytes that look exactly like a real secret — but the peer holds a different value.'
              : 'A genuine agreed secret. Indistinguishable, at this interface, from the rejection case above.',
          }),
        ]),
      },
    ];

    const list = el('ol', { class: 'step-list' });
    steps.forEach((s, i) => {
      const shown = i < revealed;
      const attrs: Record<string, string | boolean> = {
        class: `step${shown ? ' is-revealed' : ''}${i === revealed - 1 ? ' is-active' : ''}${i < revealed - 1 ? ' is-done' : ''}`,
      };
      if (!shown) attrs.hidden = true; // real users reveal it; the a11y gate un-hides to scan
      list.append(el('li', attrs, [el('h3', { class: 'step-title', text: s.t }), s.body]));
    });
    stepWrap.append(list);
    rebuildControls(false);
  };

  subscribers.push(() => {
    revealed = 1;
    render();
  });
  render();
  p.append(
    incompleteComparisonCaseStudy(),
    scopeNote(
      'the lattice math behind K-PKE.Decrypt (LWE, the NTT) — this lab shows the FO wrapper around it; the lattice internals are in the kyber-vault demo, linked below.',
    ),
  );
  return p;
}

function incompleteComparisonCaseStudy(): HTMLElement {
  // Eight schematic bytes keep the failure visible. These are not ML-KEM wire
  // bytes or a reproduction of the paper's chosen-ciphertext key recovery.
  const original = Uint8Array.from([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]);
  const changed = Uint8Array.from(original);
  changed[7] ^= 1;
  const result = compareCiphertexts(original, changed, 7);
  return el('details', { class: 'more', id: 'incomplete-comparison' }, [
    el('summary', { text: 'Research update: what if the comparison skips a byte?' }),
    el('p', { class: 'note', text: 'Simulated eight-byte illustration: one bit changes in the last byte. Comparing all eight bytes rejects it; a faulty check of only the first seven accepts it.' }),
    byteView('expected ciphertext (schematic)', original, { limit: 8 }),
    byteView('received ciphertext (schematic)', changed, { diffAgainst: original, limit: 8 }),
    el('p', { class: 'note', text: `Full comparison: ${result.fullMatch ? 'MATCH' : 'MISMATCH'}. Truncated comparison: ${result.partialMatch ? 'MATCH (BUG)' : 'MISMATCH'}. The lab’s real ML-KEM-768 decapsulation still compares the entire ciphertext.` }),
    el('p', { class: 'note' }, [
      'Das, ',
      // Pointers and qualifiers below are scoped the way the paper scopes them,
      // which is not uniformly: Table 1 (p. 5) carries both hardware percentages,
      // but only the NEON run is emulated and the AVX2 run is native. The full-key
      // figure is a model result rather than a hardware one, and the paper itself
      // marks that model optimistic. The deployed-protocol reach is the paper’s own
      // argument, which it twice declines to call demonstrated.
      el('a', { href: 'https://eprint.iacr.org/2026/1682', target: '_blank', rel: 'noopener' }, ['ePrint 2026/1682']),
      ' (preprint, 15 August 2026) reports partial recovery of the 2048 secret coefficients of ML-KEM-1024 from affected wolfSSL binaries. Table 1 on p. 5 carries both hardware figures: 98.0% at 400 ciphertexts on the AVX2 backend, which is native x86-64, and 98.5% at 600 on NEON, which is ARM64 under QEMU emulation; §5 on pp. 5–6 describes both runs. The full key is reached in the paper’s compressed kyber-py reference model rather than on hardware, and that model assumes idealized ±q/64 measurement noise: it recovers 2047 of 2048 coefficients by 700 ciphertexts and all 2048 at about 1300 ciphertexts (p. 6). The paper marks those model counts optimistic, because the live measurement noise is not the clean i.i.d. ±q/64 the model assumes. The attack assumes a reused key and a constructed plaintext-checking oracle, and §6.2 on p. 7 requires all 10^5–10^6 decapsulations to land on one key before it rotates; ciphertext counts are not query counts. The exported keypair is used to score recovery, not as attack input. §6.2 argues that HPKE static recipients and KEMTLS long-term keys are reachable when the key is long-lived, and less so under frequent rotation; the paper labels that reach argued, not demonstrated, on pp. 3 and 7. This page does not show that any deployed protocol exposes the same oracle. This byte model shows only the comparison failure; it does not reproduce key recovery or establish a break of correct ML-KEM.',
    ]),
    el('p', { class: 'note' }, [
      'September 27, 2026 extension: ',
      el('a', { href: 'https://eprint.iacr.org/2026/2239.pdf', target: '_blank', rel: 'noopener' }, ['Das, ePrint 2026/2239 (preprint)']),
      ' reports recovery on ML-KEM-512/768/1024 with one unverified ciphertext v coordinate, using deliberately faulty comparison simulations on kyber-py. The identifiability theorem assumes a stated regularity condition; recovery costs are empirical and key-dependent. The single-v result does not cover an unchecked u coordinate. Our eight-byte illustration does not reproduce key recovery or show a break of correct ML-KEM.',
    ]),
  ]);
}

function candidate(label: string, bytes: Uint8Array, chosen: boolean): HTMLElement {
  return el('div', { class: `candidate ${chosen ? 'is-chosen' : 'is-dropped'}` }, [
    el('span', { class: 'candidate-tag' }, [
      el('span', { class: 'candidate-mark', 'aria-hidden': 'true', text: chosen ? '▶' : '·' }),
      el('span', { text: chosen ? `${label} — RETURNED` : `${label} — discarded` }),
    ]),
    byteView(label, bytes, { limit: 16 }),
  ]);
}

// ── Panel 2: one ciphertext, two callers, side by side ───────────────────────
function callersPanel(): HTMLElement {
  const p = panel(
    'callers',
    '2 · Same ciphertext, two callers',
    'The KEM does its job identically for both. The only difference is the code around it. Notice the two indicators never merge: “Decaps returned 32 bytes” is a fact; the verdict is a separate judgement about whether the system should have trusted them.',
  );

  const grid = el('div', { class: 'caller-grid' });
  p.append(grid);

  const render = () => {
    clear(grid);
    grid.append(callerCard('safe'), callerCard('broken'));
  };

  const callerCard = (which: 'safe' | 'broken'): HTMLElement => {
    const c = currentCiphertext();
    const resident =
      state.residentKind === 'previous' ? state.previousSecret.slice() : new Uint8Array(32).fill(0xde);
    const buffer: FfiBuffer = { bytes: resident, wasWritten: false };
    const outcome =
      which === 'safe'
        ? safeReceiver(state.hello, c, state.bob.secretKey, state.hello.sharedSecret)
        : brokenReceiver(buffer, c, state.bob.secretKey, state.hello.sharedSecret);

    const title = which === 'safe' ? 'SAFE caller' : 'BROKEN caller (fail-open)';
    const sub =
      which === 'safe'
        ? 'uniform handling + authenticated confirmation MAC'
        : 'ignores rc, no confirmation — proceeds regardless';

    const card = el('div', { class: `caller-card caller-${which} verdict-${outcome.verdict}` }, [
      el('h3', { class: 'caller-name', text: title }),
      el('p', { class: 'caller-sub', text: sub }),
      cryptoResultBadge(outcome.cryptoResult),
      verdictBadge(outcome.verdict, outcome.sessionEstablished ? 'session established' : 'no session'),
      el('p', { class: 'caller-note', text: outcome.note }),
    ]);
    if (outcome.sessionKeyedOn.length) {
      card.append(byteView('session keyed on (first 16 bytes)', outcome.sessionKeyedOn, { limit: 16 }));
    }
    return card;
  };

  subscribers.push(render);
  render();
  return p;
}

// ── Panel 3: the fail-open output buffer — the scoped centerpiece ────────────
const FFI_CODE = `uint8_t ss[32];                       // caller-allocated, uninitialized
int rc = OQS_KEM_decaps(kem, ss, ct, sk);
// rc checked into a variable, never branched on
derive_session_key(ss);               // consumed regardless`;

function bufferPanel(): HTMLElement {
  const p = panel(
    'buffer',
    '3 · The fail-open output buffer',
    'The one memory lesson in this lab. A real FFI shape: a caller-allocated 32-byte buffer, a return code captured but never branched on, and a session key derived from the buffer no matter what. When Decaps rejects a malformed ciphertext it leaves the buffer untouched — so the session keys on whatever was resident.',
  );

  const codeEl = el('pre', {
    class: 'code',
    role: 'region',
    'aria-label': 'The fail-open C caller',
    tabindex: '0',
  }, [el('code', { text: FFI_CODE })]);

  const residentToggle = el('div', { class: 'control-row', role: 'group', 'aria-label': 'What is resident in the buffer' }, [
    el('span', { class: 'toggle-label', text: 'Buffer starts holding:' }),
    button('Uninitialized stack garbage', () => {
      state.residentKind = 'garbage';
      notify();
    }),
    button("A previous call's shared secret", () => {
      state.residentKind = 'previous';
      notify();
    }),
  ]);

  const out = el('div', { class: 'buffer-out' });
  p.append(codeEl, residentToggle, out);

  const render = () => {
    clear(out);
    const c = currentCiphertext();
    const resident =
      state.residentKind === 'previous' ? state.previousSecret.slice() : new Uint8Array(32).fill(0xde);
    const before = resident.slice();
    const buffer: FfiBuffer = { bytes: resident, wasWritten: false };
    const outcome = brokenReceiver(buffer, c, state.bob.secretKey, state.hello.sharedSecret);

    const wrote = buffer.wasWritten;
    out.append(
      el('ol', { class: 'buffer-steps' }, [
        step('①  Allocate ss[32]', byteView(`resident bytes (${state.residentKind === 'previous' ? "previous call's secret" : 'stack garbage'})`, before, { limit: 32 })),
        step(
          `②  rc = OQS_KEM_decaps(...) → rc = ${outcome.cryptoResult.returnCode}${wrote ? ' (buffer written)' : ' (buffer NOT written)'}`,
          byteView('ss after the call', buffer.bytes, { diffAgainst: before, limit: 32 }),
        ),
        step(
          '③  derive_session_key(ss) — runs regardless of rc',
          el('div', {}, [
            byteView('bytes the session actually keyed on', outcome.sessionKeyedOn, { limit: 32 }),
            el('div', { class: 'buffer-verdicts' }, [
              cryptoResultBadge(outcome.cryptoResult),
              verdictBadge(outcome.verdict, wrote ? undefined : 'keyed on resident bytes'),
            ]),
            el('p', { class: 'note', text: outcome.note }),
          ]),
        ),
      ]),
    );
  };

  subscribers.push(render);
  render();
  p.append(
    scopeNote(
      'a general memory-zeroization tour. The single lesson is this output buffer at the KEM boundary; secret-wiping elsewhere is out of scope.',
    ),
  );
  return p;
}

function step(title: string, body: HTMLElement): HTMLElement {
  return el('li', { class: 'buffer-step' }, [el('h3', { class: 'step-title', text: title }), body]);
}

// ── Panel 4: the oracle surface ──────────────────────────────────────────────
function oraclePanel(): HTMLElement {
  const p = panel(
    'oracle',
    '4 · The oracle a chatty caller hands out',
    'A caller must not reveal WHY a decapsulation failed — across ANY channel. The SAFE caller answers every failure identically. A “verbose” broken caller differs by valid vs. invalid ciphertext in three ways at once: the message text, its length, and the code path it takes (a timing tell). Any one of those is a plaintext-checking oracle. Flip a bit above and watch all three flip.',
  );

  const out = el('div', { class: 'oracle-out' });
  p.append(out);

  const render = () => {
    clear(out);
    const c = currentCiphertext();
    const wellFormed = isWellFormed(c);
    const rejected = wellFormed ? decapsulateTraced(c, state.bob.secretKey).implicitReject : true;
    const verbose = verboseOracleProfile();

    // Each channel: what the caller emits for a valid vs. an invalid ciphertext.
    const safeChannels: OracleChannel[] = [
      { name: 'message', valid: 'handshake failed', invalid: 'handshake failed' },
      { name: 'length (bytes)', valid: String('handshake failed'.length), invalid: String('handshake failed'.length) },
      { name: 'code path (timing)', valid: 'single path — constant shape', invalid: 'single path — constant shape' },
    ];
    const verboseChannels: OracleChannel[] = [
      { name: 'message', valid: verbose.validText, invalid: verbose.invalidText },
      { name: 'length (bytes)', valid: String(verbose.validText.length), invalid: String(verbose.invalidText.length) },
      { name: 'code path (timing)', valid: 'accept path', invalid: 'early-return on FO mismatch' },
    ];

    out.append(
      el('div', { class: 'oracle-grid' }, [
        oracleCol('SAFE caller', safeChannels, rejected),
        oracleCol('Verbose broken caller', verboseChannels, rejected),
      ]),
    );
  };

  subscribers.push(render);
  render();

  p.append(
    el('p', { class: 'note', text: 'The timing channel is modeled as control flow (which branch the code takes), not benchmarked in your browser — real timing recovery is out of scope; see kyberslash.' }),
    el('div', { class: 'callout callout-precise' }, [
      el('span', { class: 'callout-icon', 'aria-hidden': 'true', text: 'ℹ' }),
      el('p', {
        html:
          'Precise consequence: such an oracle enables published chosen-ciphertext attacks that recover the ML-KEM <strong>decapsulation (private) key</strong> — a confidentiality key. A KEM authenticates <em>nobody</em>, so there is no separate “authentication key” to lose here. This lab exposes the surface; it does <strong>not</strong> run the recovery — see the kyberslash demo below.',
      }),
    ]),
    scopeNote(
      'a working key-recovery or timing attack. The Kyber plaintext-checking oracle and KyberSlash timing recovery are named and linked, not executed here.',
    ),
    el('p', { class: 'note', id: 'pc-oracle-sidechannel' }, [
      'December 8, 2026 research update (preprint · demonstrated under a physical leakage and profiling model): ',
      el('a', { href: 'https://eprint.iacr.org/2026/3152', target: '_blank', rel: 'noopener' }, ['Tran, Hermelink, Mårtensson, Petri, Zhang, Guo and Johansson, ePrint 2026/3152']),
      ' (preprint, received December 1, 2026) study plaintext-checking oracles obtained from a physical side channel rather than from a caller’s error message. The attacker measures leakage from the device during decapsulation and first profiles a device of the same type to build templates. On STM32F415 boards running unmasked (pqm4) and masked (mkm4) ML-KEM, across seven physical setups, the techniques reduce the queries needed for key recovery, by up to about 2.2× on devices. Cross-device, the unmasked implementation was fully recovered after recalibration; masked cross-device results were mixed, and some of their full-key figures are extrapolated. This is not a remote attack and not a break of ML-KEM: it needs physical measurement of the target and a profiled device. It is distinct from the simulated caller feedback above, which models software revealing why decapsulation failed. This lab measures no power, electromagnetic or timing leakage and does not reproduce the paper’s results.',
    ]),
  );
  return p;
}

interface OracleChannel {
  name: string;
  valid: string;
  invalid: string;
}

function oracleCol(name: string, channels: OracleChannel[], currentlyInvalid: boolean): HTMLElement {
  const anyDistinguish = channels.some((ch) => ch.valid !== ch.invalid);
  const activeCell = (active: boolean, text: string): HTMLElement =>
    el('td', { class: active ? 'oracle-now' : '' }, [
      document.createTextNode(`“${text}”`),
      active ? el('span', { class: 'vh', text: ' (this ciphertext)' }) : document.createComment(''),
    ]);
  const rows = channels.map((ch) => {
    const leaks = ch.valid !== ch.invalid;
    return el('tr', { class: leaks ? 'oracle-row-leak' : 'oracle-row-uniform' }, [
      el('th', { scope: 'row', text: ch.name }),
      activeCell(!currentlyInvalid, ch.valid),
      activeCell(currentlyInvalid, ch.invalid),
      el('td', {}, [
        el('span', { class: leaks ? 'chan-flag chan-flag-bad' : 'chan-flag chan-flag-ok' }, [
          el('span', { 'aria-hidden': 'true', text: leaks ? '✗ ' : '✓ ' }),
          document.createTextNode(leaks ? 'leaks' : 'uniform'),
        ]),
      ]),
    ]);
  });
  return el('div', { class: `oracle-col ${anyDistinguish ? 'is-oracle' : 'is-uniform'}` }, [
    el('h3', { class: 'oracle-name', text: name }),
    el('table', { class: 'oracle-table' }, [
      el(
        'caption',
        { class: 'vh', text: `${name}: response channels for valid vs. invalid ciphertext; the current ciphertext's cell is marked` },
        [],
      ),
      el('thead', {}, [
        el('tr', {}, [
          el('th', { scope: 'col', text: 'channel' }),
          el('th', { scope: 'col', text: 'valid ct' }),
          el('th', { scope: 'col', text: 'invalid ct' }),
          el('th', { scope: 'col', text: 'signal' }),
        ]),
      ]),
      el('tbody', {}, rows),
    ]),
    el('p', {
      class: anyDistinguish ? 'oracle-flag oracle-flag-bad' : 'oracle-flag oracle-flag-ok',
    }, [
      el('span', { class: 'oracle-flag-icon', 'aria-hidden': 'true', text: anyDistinguish ? '✗' : '✓' }),
      document.createTextNode(
        anyDistinguish ? ' Distinguishable → plaintext-checking oracle' : ' Identical on every channel → no signal',
      ),
    ]),
  ]);
}

// ── Panel 5: provenance ──────────────────────────────────────────────────────
function provenancePanel(): HTMLElement {
  const p = panel(
    'provenance',
    '5 · “32 bytes arrived” is not “a secret with the intended party”',
    'One ciphertext, encapsulated to Bob. Bob decapsulates it and gets the agreed secret. Carol — the wrong recipient — decapsulates the SAME ciphertext and also gets 32 well-formed bytes. A caller that treats “I got 32 bytes” as “we share a secret” cannot tell these apart.',
  );

  const out = el('div', { class: 'prov-out' });
  p.append(out);

  const render = () => {
    clear(out);
    const r = provenanceCheck(state.bob, state.carol, state.message);
    out.append(
      el('div', { class: 'prov-grid' }, [
        provCard('Bob (intended recipient)', r.bobSecret, r.bobIsAgreed, r.bobBytes, r.bobConfirms),
        provCard('Carol (wrong recipient)', r.carolSecret, r.carolIsAgreed, r.carolBytes, r.carolConfirms),
      ]),
    );
  };

  subscribers.push(render);
  render();

  p.append(
    el('div', { class: 'callout callout-precise' }, [
      el('span', { class: 'callout-icon', 'aria-hidden': 'true', text: '🔑' }),
      el('p', {
        html:
          'A <strong>confirmation MAC over the transcript</strong>, keyed from each party’s secret, checks possession of the matching secret for this exchange: it verifies for Bob and fails for Carol. Identifying Bob additionally requires a trusted binding between Bob and his public key; the tag alone does not supply that binding. A caller that reads any 32 bytes as success skips the possession check entirely. Key-committing constructions address a separate property — see commit-gate below.',
      }),
    ]),
    scopeNote('a full authenticated key exchange. Provenance here is one lesson; building the handshake around it is a separate demo.'),
  );
  return p;
}

function provCard(
  name: string,
  secret: Uint8Array,
  agreed: boolean,
  bytes: number,
  confirms: boolean,
): HTMLElement {
  return el('div', { class: `prov-card ${agreed ? 'prov-agreed' : 'prov-ghost'}` }, [
    el('h3', { class: 'prov-name', text: name }),
    el('div', { class: 'prov-fact' }, [
      el('span', { class: 'prov-fact-label', text: 'Bytes received' }),
      el('span', { class: 'prov-fact-val', text: String(bytes) }),
    ]),
    el('div', { class: `indicator ${agreed ? 'v-accept' : 'v-alarm'}` }, [
      el('span', { class: 'indicator-kicker', text: 'Provenance' }),
      el('span', { class: 'indicator-body' }, [
        el('span', { class: 'indicator-icon', 'aria-hidden': 'true', text: agreed ? '✓' : '✗' }),
        el('span', { class: 'indicator-text', text: agreed ? 'AGREED with sender' : 'NOT agreed — a ghost secret' }),
      ]),
    ]),
    // The fix, shown: the confirmation MAC over the transcript.
    el('div', { class: `indicator ${confirms ? 'v-accept' : 'v-alarm'}` }, [
      el('span', { class: 'indicator-kicker', text: 'Confirmation MAC (the fix)' }),
      el('span', { class: 'indicator-body' }, [
        el('span', { class: 'indicator-icon', 'aria-hidden': 'true', text: confirms ? '✓' : '✗' }),
        el('span', { class: 'indicator-text', text: confirms ? 'VERIFIES — secret is bound' : 'FAILS — no shared transcript' }),
      ]),
    ]),
    byteView(`${name} secret`, secret, { limit: 16 }),
  ]);
}

function kv(label: string, value: string, tone?: 'accept' | 'alarm'): HTMLElement {
  return el('div', { class: `indicator${tone ? ' v-' + tone : ''}` }, [
    el('span', { class: 'indicator-kicker', text: label }),
    el('span', { class: 'indicator-body' }, [
      el('span', { class: 'indicator-icon', 'aria-hidden': 'true', text: tone === 'accept' ? '✓' : tone === 'alarm' ? '✗' : '•' }),
      el('span', { class: 'indicator-text', text: value }),
    ]),
  ]);
}

function malformedPanel(): HTMLElement {
  const p = panel(
    'malformed',
    '6 · Keys that bind nothing',
    'A shared secret is supposed to pin down the ciphertext and the public key that made it. Against a maliciously built decapsulation key, ML-KEM pins down neither — Schmieg, “Unbindable Kemmy Schmidt” (2024). The keys below are real ML-KEM-768 keys with one documented byte field edited; every secret is a real decapsulation.',
  );

  const ctOut = el('div', { class: 'malformed-out', id: 'malformed-ct-out' });
  const pkOut = el('div', { class: 'malformed-out', id: 'malformed-pk-out' });
  const coinOut = el('div', { class: 'malformed-out', id: 'malformed-coin-out' });

  const renderCt = (r: MalBindKCt): void => {
    clear(ctOut);
    ctOut.append(
      el('div', { class: 'prov-grid' }, [
        el('div', { class: 'prov-card' }, [
          el('h4', { class: 'prov-name', text: 'Party 0 — honest encapsulation to ek₀' }),
          byteView('c₀ (party 0’s ciphertext)', r.c0, { limit: 12 }),
          byteView('K₀', r.K0, { limit: 16 }),
        ]),
        el('div', { class: 'prov-card' }, [
          el('h4', { class: 'prov-name', text: 'Party 1 — decaps c₁ under a key whose h = H(ek₀)' }),
          byteView('c₁ (a different ciphertext)', r.c1, { diffAgainst: r.c0, limit: 12 }),
          byteView('K₁', r.K1, { diffAgainst: r.K0, limit: 16 }),
        ]),
      ]),
      kv('Same shared secret', r.sameSecret ? 'K₀ = K₁, byte for byte' : 'different', r.sameSecret ? 'alarm' : 'accept'),
      kv('Different ciphertext', r.differentCiphertext ? 'c₀ ≠ c₁' : 'same', 'accept'),
      kv('Different public key', r.differentPublicKey ? 'ek₀ ≠ ek₁' : 'same', 'accept'),
      el('p', { class: 'panel-note', text: 'Bound? No. One secret, two ciphertexts, two public keys — MAL-BIND-K-CT fails. This decaps is the lab’s transparent FO, which follows Algorithm 18 without the §7.3 input check.' }),
      kv('FIPS 203 §7.3 hash check (re-hash ek, compare to stored h)', r.hashCheckRejects ? 'REJECTS the tampered key — the mitigation' : 'passes', r.hashCheckRejects ? 'accept' : 'alarm'),
      kv('@noble’s decapsulate enforces that check', r.libraryEnforcesCheck ? 'throws on the tampered key — real ML-KEM-768 here is not vulnerable to this one' : 'does not', r.libraryEnforcesCheck ? 'accept' : 'alarm'),
    );
  };
  const renderPk = (r: MalBindKPk): void => {
    clear(pkOut);
    pkOut.append(
      el('div', { class: 'prov-grid' }, [
        el('div', { class: 'prov-card' }, [
          el('h4', { class: 'prov-name', text: 'Key 0 (ek₀), seed z' }),
          byteView('K₀ = J(z ‖ c)', r.K0, { limit: 16 }),
        ]),
        el('div', { class: 'prov-card' }, [
          el('h4', { class: 'prov-name', text: 'Key 1 (ek₁), the SAME seed z' }),
          byteView('K₁ = J(z ‖ c)', r.K1, { diffAgainst: r.K0, limit: 16 }),
        ]),
      ]),
      byteView('the one random ciphertext c, decapsulated under both', r.c, { limit: 12 }),
      kv('Same shared secret', r.sameSecret ? 'K₀ = K₁' : 'different', r.sameSecret ? 'alarm' : 'accept'),
      kv('Different public key', r.differentPublicKey ? 'ek₀ ≠ ek₁' : 'same', 'accept'),
      kv('It is the implicit-rejection secret', r.isImplicitReject ? 'K = J(z ‖ c), the FO rejection branch' : 'no', 'accept'),
      kv('FIPS 203 hash check on BOTH keys', r.hashCheckPassesBoth ? 'PASSES — it cannot see this' : 'rejects', r.hashCheckPassesBoth ? 'alarm' : 'accept'),
      el('div', { class: 'prov-grid' }, [
        el('div', { class: 'prov-card prov-agreed' }, [
          el('h4', { class: 'prov-name', text: 'The fix — bind ek₀: HKDF(K₀, ek₀ ‖ c)' }),
          byteView('K₀ with public key bound in', r.K0Bound, { limit: 16 }),
        ]),
        el('div', { class: 'prov-card prov-agreed' }, [
          el('h4', { class: 'prov-name', text: 'The fix — bind ek₁: HKDF(K₁, ek₁ ‖ c)' }),
          byteView('K₁ with public key bound in', r.K1Bound, { diffAgainst: r.K0Bound, limit: 16 }),
        ]),
      ]),
      kv('With the public key bound in', r.boundKeysDiffer ? 'K₀ bound ≠ K₁ bound — the collision is broken' : 'still equal', r.boundKeysDiffer ? 'accept' : 'alarm'),
      el('p', { class: 'panel-note', text: 'The keys are internally consistent (each h still equals its own H(ek)); only the implicit-rejection seed z is shared, and the rejection secret J(z ‖ c) never involves the public key, so the FIPS 203 hash check cannot see this. The fix is to bind the public key into the derived session key: HKDF(shared secret, ek ‖ c) above differs for the two keys because ek₀ ≠ ek₁, even though the raw secret is identical (Schmieg, “Unbindable Kemmy Schmidt”, 2024). Act 5’s confirmation MAC does NOT supply this — its transcript is the ciphertext only, so two keys that share one secret and one ciphertext would still agree there.' }),
    );
  };
  const renderCoin = (): void => {
    clear(coinOut);
    const r = coinToKey(state.bob.publicKey);
    coinOut.append(
      byteView('m (the 32-byte encapsulation coin)', r.m, { limit: 16 }),
      byteView('K = G(m ‖ H(ek))[:32], from the coin and the public key alone', r.keyFromCoin, { limit: 16 }),
      byteView('K from a real encapsulation of the same m', r.keyFromEncaps, { diffAgainst: r.keyFromCoin, limit: 16 }),
      kv('The coin IS the key', r.matches ? 'identical — no ciphertext needed' : 'differ', r.matches ? 'alarm' : 'accept'),
      el('p', { class: 'panel-note', text: 'K = G(m ‖ H(ek)) is fixed before the ciphertext exists (Tehrani, Buchanan & Lemoudden). Whoever learns the coin m has the session key. A generator that quietly makes m predictable is externally invisible and parameter-controlled — the Dual_EC_DRBG shape the Corrupted Oracle lab draws out.' }),
    );
  };

  renderCt(malBindKCt());
  renderPk(malBindKPk());
  renderCoin();

  p.append(
    el('div', { class: 'callout' }, [
      el('h3', { class: 'callout-title', text: 'Algorithm 2 — MAL-BIND-K-CT: one secret, two ciphertexts' }),
      el('div', { class: 'button-row' }, [button('Run with fresh keys', () => renderCt(malBindKCt()))]),
      ctOut,
    ]),
    el('div', { class: 'callout' }, [
      el('h3', { class: 'callout-title', text: 'Algorithm 3 — MAL-BIND-K-PK: one secret, two public keys' }),
      el('div', { class: 'button-row' }, [button('Run with fresh keys', () => renderPk(malBindKPk()))]),
      pkOut,
    ]),
    el('div', { class: 'callout' }, [
      el('h3', { class: 'callout-title', text: 'The encapsulation coin is the key' }),
      el('div', { class: 'button-row' }, [button('Derive K from the coin only', renderCoin)]),
      coinOut,
    ]),
    scopeNote('a protocol. These are properties of the KEM primitive against malicious keys; a deployment that needs binding mixes the public key into the derived key (shown above, and NOT what act 5’s ciphertext-only confirmation MAC does) and validates keys it did not generate (FIPS 203 §7.3).'),
  );
  return p;
}

export function buildLab(root: HTMLElement): void {
  // The one screen-reader live region for the whole lab.
  announcer = el('div', { class: 'vh', role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' });

  root.append(
    el('section', { class: 'controls-panel', 'aria-label': 'Tamper controls' }, [
      el('h2', { class: 'panel-title', text: 'Break it yourself' }),
      el('p', {
        class: 'panel-lead',
        text: 'These controls drive the attack panels below against the real ML-KEM-768 primitive and verifier. Flip a bit and watch honest crypto produce a dishonest outcome downstream. The separate research-update illustration is explicitly simulated.',
      }),
      mutationControls(),
      announcer,
    ]),
    foPanel(),
    callersPanel(),
    bufferPanel(),
    oraclePanel(),
    provenancePanel(),
    malformedPanel(),
    securityMatrix(),
  );

  // Narrate every change through the single announcer, after the panels register.
  subscribers.push(announce);
  announce();
  // Normalize the URL to the current (possibly linked) scenario. A Challenge link keeps its address.
  if (!isChallengeLink()) writeScenario();
}
