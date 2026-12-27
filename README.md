# crypto-lab-kem-trap

**KEM Trap** — a browser demo of ML-KEM-768 decapsulation failure semantics: how caller behavior affects a KEM even when its output matches a published test vector.

**Live demo:** https://systemslibrarian.github.io/crypto-lab-kem-trap/

The official NIST ACVP example used here is ML-KEM-768 encapsulation test case 26. The project also checks three deterministic examples against its library reference. Matching these bytes establishes the recorded test outcomes. Product validation requires a separate validation record.

## Security-property matrix

Panel 6 connects six scenarios to the property at issue, required attacker access,
evidence and limits. Filter by confidentiality, agreement or peer authentication.
Algorithm security, executed browser examples, a schematic fault and published
hardware experiments remain distinct; this is not a security-rating table or a
new attack implementation. The existing research note retains its binary/model
qualifications and query-budget caveats.

Key confirmation establishes matching-secret possession in the modeled exchange;
peer identity additionally requires a trusted public-key binding and suitable
protocol. Sources: [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203),
[SP 800-227](https://doi.org/10.6028/NIST.SP.800-227),
[incomplete-comparison research](https://eprint.iacr.org/2026/1682), and
[KyberSlash](https://eprint.iacr.org/2024/1049).

## What It Is

This lab has seven panels and a Challenge. In the Challenge you write your own attack in Python: you read a secret note because Bob's code drops the return code of Decaps, and you measure how often it works.

A KEM (key-encapsulation mechanism) lets two parties agree on a shared secret: one side encapsulates a fresh secret under the other's public key, the other decapsulates it. **ML-KEM-768** is the post-quantum KEM standardized in **FIPS 203** (Category 3, `1184`-byte public key / `2400`-byte secret key / `1088`-byte ciphertext / `32`-byte secret).

The subject of this lab is the one thing FIPS 203 §6.3 (Algorithm 18, `ML-KEM.Decaps_internal`) makes non-negotiable: **For a ciphertext of the right length, decapsulation never fails loudly.** (§7.3's `ML-KEM.Decaps`, Algorithm 21, specifies the ciphertext, decapsulation-key and hash input checks and then calls it.) It runs a Fujisaki–Okamoto (FO) transform — decrypt, re-encrypt, compare — and on a mismatch it does **not** raise an error. It returns `J(z‖c)`, a per-key pseudorandom secret derived from the implicit-rejection key `z`. Either way, the caller receives exactly 32 clean bytes. That is a deliberate security property (it closes a class of chosen-ciphertext attacks), and it means **every remaining security decision belongs to the caller.** If the caller treats "I received 32 bytes" as "I share the intended secret with the intended party," the KEM's guarantees are already gone.

**Standards reviewed 15 November 2026:** implicit rejection is specified in [FIPS 203 §6.3](https://csrc.nist.gov/pubs/fips/203/final) (Algorithm 18, `ML-KEM.Decaps_internal`); §7.3 (Algorithm 21, `ML-KEM.Decaps`) specifies the decapsulation input checks. Earlier text cited §7.3 for the implicit-rejection branch.

**Security model:** the ML-KEM operations are real (`@noble/post-quantum`, which passes the NIST ACVP ML-KEM test suite) and run entirely in your browser. The two "callers" — SAFE and BROKEN — are deliberately minimal models built to expose one failure each. **Not production crypto — a teaching demo.** No backend; all key material is per-session in memory and never persisted.

### What's real vs. simulated

- **Real:** ML-KEM-768 KeyGen / Encaps / Decaps; the FO transform's implicit-rejection branch, reconstructed transparently from the reference's own tested math surfaces (`K-PKE.Decrypt` hand-rolled, re-encryption via the real `encapsulate`, `J(z‖c)` via real SHAKE256) and **KAT-checked byte-for-byte against the reference `decapsulate`**; the confirmation MAC (HMAC-SHA256) and session KDF (HKDF-SHA256).
- **Simulated (a labelled model):** the FFI boundary — a caller-allocated output buffer, a liboqs-style return code, and a "resident bytes" buffer. This is a faithful model of a real C fail-open shape, not an emulated Rust/WASM FFI.

### What it does **NOT** prove

- It does **not** run a key-recovery attack. It exposes the oracle *surface*; it does not exploit it. The Challenge reads one note through a dropped return code and never learns Bob's private key.
- It does **not** demonstrate the lattice math (LWE/NTT) inside `K-PKE.Decrypt` — that's [kyber-vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/).
- It does **not** cover Kyber's plaintext-checking oracle attack or KyberSlash timing recovery — those are named and linked, not executed ([kyberslash](https://systemslibrarian.github.io/crypto-lab-kyberslash/)).
- It is **not** a general memory-zeroization lab. The one memory lesson is the fail-open output buffer.

## Exhibits

1. **The Fujisaki–Okamoto branch** — reveal a real Decapsulation one step at a time: receive `c` → decrypt to `m'` → re-encrypt to `c'` → compare → branch to `K̂` (agreed) or `K̄ = J(z‖c)` (implicit rejection). Every intermediate is shown, not asserted; the byte views centre on the exact byte you flipped, and both candidate secrets are displayed with the returned one highlighted.
2. **Same ciphertext, two callers** — SAFE vs. BROKEN side by side. The **cryptographic result** ("Decaps returned 32 bytes") and the **security verdict** (ACCEPT / REJECT / ALARM) are rendered as *separate* indicators and never merged. A forged-but-accepted outcome renders as ALARM, not green.
3. **The fail-open output buffer** — the scoped centerpiece, modeled on a real FFI shape: `rc` captured but never branched on, `derive_session_key(ss)` run regardless. Watch the 32-byte buffer hold stack garbage or a previous call's secret, then watch the session key on it when Decaps rejects a malformed ciphertext and leaves the buffer untouched.
4. **The oracle a chatty caller hands out** — the SAFE caller answers every failure identically; a verbose broken caller differs across three channels at once (message text, length, and code path / timing). Any one is a plaintext-checking oracle. Flip a bit and watch all three flip. (The timing channel is modeled as control flow, not benchmarked.)
5. **Provenance** — one ciphertext to Bob; Bob gets the agreed secret, Carol (the wrong recipient) also gets 32 well-formed bytes. "32 bytes arrived" is not "a secret with the intended party" — and the panel *shows* the fix: a confirmation MAC over the transcript verifies for Bob and fails for Carol.
6. **Keys that bind nothing** — ML-KEM is neither MAL-BIND-K-CT nor MAL-BIND-K-PK against a *maliciously built* decapsulation key (Schmieg, "Unbindable Kemmy Schmidt", 2024). One shared secret is recovered from two different ciphertexts and two different public keys: the FIPS 203 §7.3 hash check catches the first (and `@noble` enforces it, so real ML-KEM-768 is not vulnerable to that one), while the second collides through a shared implicit-rejection seed `z` the hash check cannot see. The fix — binding the public key into the derived key, `HKDF(ss, ek‖c)` — is *shown*: the two keys differ once `ek` is mixed in, which act 5's ciphertext-only confirmation MAC does not do.

The **Kyber / ML-KEM security-property matrix** panel then summarises the properties by attacker access and what was actually demonstrated.

**Challenge** — after the panels, you write the attack on panel 3's caller yourself, in Python, and measure it over fresh games. See the next section.

**Break-it-yourself:** the tamper controls (flip a bit, corrupt the length, regenerate keys) drive the attack panels against the real primitive and verifier. The separate research-update illustration is a labelled byte-comparison model, not a run against ML-KEM.

## Challenge: read the note that a dropped return code gives away

Bob seals (encrypts) a secret note of 16 bytes for Alice with the session key of her connection. Your program is on the path between them. It is one Python function, `recover(oracle) -> bytes`, and it runs in the page.

| Method | What the program receives | Limit in one game |
| --- | --- | --- |
| `oracle.info()` | Alice's ciphertext and Bob's public greeting | 16 calls together with `encapsulate()` |
| `oracle.encapsulate()` | a new ciphertext for Bob and the shared secret inside it | 16 calls together with `info()` |
| `oracle.connect(ciphertext)` | Bob's answer on the program's own connection, with the greeting sealed | 8 calls together with `replace_alice()` |
| `oracle.replace_alice(ciphertext)` | Bob's answer on Alice's connection, with the note sealed | 1 call |

A ciphertext may have any length from 0 to 2048 bytes. **A game is won when two things are true:** the 16 returned bytes are Alice's note, and Decaps refused the ciphertext that the program put on Alice's connection (its return code was not 0). The second rule keeps out an ordinary session opened in Alice's place, which is possible because a KEM does not say who is calling. The program can replace only Alice's ciphertext, not her confirmation tag. Every game draws a new key pair, a new session for Alice, a new session for the visitor before her, a new note and new nonces.

| Program | BROKEN caller | SAFE caller |
| --- | --- | --- |
| Worked solution: open a session of your own, then send Alice's ciphertext with one byte removed | 100% | 0% |
| The same, but with one bit flipped instead of a byte removed | 0% | 0% |
| The same, but without a session of your own first | 0% | 0% |
| Starter | 0% | 0% |

These are predictions. Each 0% is a guess of 16 bytes, which is right with 1 chance in 2^128. The game uses this lab's own two callers around ML-KEM-768. It is not an attack on ML-KEM: implicit rejection does its work for every ciphertext of the right length. The mistake is in the code that drops the return code for a wrong length. In this lab's model of a library call (`oqsDecaps()` in `src/kem/callers.ts`), a wrong length gives the return code -1 and leaves the buffer as it was.

**Python kit:** the page offers `kem-trap-python-kit.zip`, which plays the same games on your own computer with Python 3.10 or newer and nothing to install (`python/` in this repository). It holds the starter, the worked solution, the game with its own plain-Python ML-KEM-768, and tests.

## When to Use It

- Teaching why KEM misuse-resistance lives in the calling protocol, not the primitive.
- Reviewing FFI boundaries (liboqs, `OQS_KEM_decaps`) where a return code is dropped or a KEM secret is consumed without a confirmation step.
- **Do NOT** use it as a KEM implementation, a security proof, or evidence about any specific product. It is a minimal teaching model.

## Live Demo

At the [live demo](https://systemslibrarian.github.io/crypto-lab-kem-trap/) you can flip a single ciphertext bit and watch the FO check fail while Decaps stays silent; corrupt the ciphertext length and watch the BROKEN caller key a session on resident buffer bytes; toggle a stale buffer between stack garbage and a previous call's secret; and see the oracle surface flip in real time. Works on mobile (panels stack < 640px) and in both light and dark themes.

## What Can Go Wrong

- **Dropped return code:** `rc` is checked into a variable but never branched on; a malformed ciphertext leaves the output buffer untouched and the session proceeds on whatever was resident.
- **No confirmation step:** the caller equates "Decaps returned 32 bytes" with "we share the intended key." A bit-flipped ciphertext yields the implicit-rejection secret `K̄`; without an authenticated confirmation MAC, the caller cannot notice the peer holds a different value.
- **A distinguishable failure response:** a caller that reveals *why* decapsulation failed (error string, length, or timing) becomes a plaintext-checking / decapsulation oracle. **Precise consequence:** such an oracle enables published chosen-ciphertext attacks that recover the ML-KEM **decapsulation (private) key** — a *confidentiality* key. A KEM authenticates nobody, so there is no separate "authentication key" at risk here.
- **Physical side-channel plaintext-checking oracle (research update, December 8, 2026; preprint · demonstrated under a physical leakage and profiling model):** [Tran, Hermelink, Mårtensson, Petri, Zhang, Guo and Johansson, ePrint 2026/3152](https://eprint.iacr.org/2026/3152) (preprint, received December 1, 2026) obtain the oracle from measured device leakage during decapsulation, after profiling a device of the same type, rather than from a caller's error message. On STM32F415 boards running unmasked (pqm4) and masked (mkm4) ML-KEM in seven physical setups, they reduce the queries needed for key recovery (up to about 2.2× on devices); cross-device, the unmasked implementation was fully recovered after recalibration, while masked results were mixed and some full-key figures are extrapolated. This is not a remote attack and not a break of ML-KEM: it requires physical measurement and profiling. It is distinct from Panel 4's simulated caller feedback, and this lab measures no physical leakage and does not reproduce the result.
- **Incomplete FO comparison:** an eight-byte illustration in Panel 1 changes an ignored tail byte; the full comparator rejects it while the deliberately truncated comparator accepts it. [Das, ePrint 2026/1682](https://eprint.iacr.org/2026/1682) (preprint, 15 August 2026) reports partial recovery of the 2048 secret coefficients of ML-KEM-1024 from affected wolfSSL binaries — 98.0% at 400 ciphertexts on native x86-64 AVX2 and 98.5% at 600 on ARM64 NEON under QEMU (Table 1 and §5, pp. 5–6). Full recovery is reported only for a compressed kyber-py reference model with idealized ±q/64 measurement noise: 2047 of 2048 coefficients by 700 ciphertexts and all 2048 at about 1300; the paper marks those model counts optimistic (§5, p. 6). The attack assumes a reused key and a constructed plaintext-checking oracle, and the reported 10^5–10^6 decapsulation queries must target that same key; ciphertext counts are not query counts (§6.2, p. 7). The exported keypair is used to score recovery, not as attack input. The paper argues that long-lived HPKE static-recipient and KEMTLS keys are reachable, but explicitly labels that protocol reach argued rather than demonstrated (pp. 3, 7). This page does not show that any deployed protocol exposes the same oracle. This model does not reproduce that attack or imply a flaw in this lab's real ML-KEM-768 implementation.
- **Provenance confusion:** treating shared-secret bytes as proof of *who* you're talking to. The bytes carry no identity; binding the secret to the transcript (a confirmation MAC or a key-committing step) is what ties it to a party.

## Real-World Usage

ML-KEM is being deployed now in hybrid TLS 1.3 key exchange, SSH, and messaging. NIST **SP 800-227** (secure use of KEMs) exists precisely because the primitive's guarantees are conditional on correct caller behavior: confirm the shared secret through an authenticated step, handle Decaps uniformly, and never build a distinguishable failure path. The FFI shape modeled here mirrors real integrations against liboqs's `OQS_KEM_decaps`.

**Research extension:** [Das, ePrint 2026/2239](https://eprint.iacr.org/2026/2239.pdf) (preprint, September 27, 2026) extends the earlier tail-comparison case: full key recovery is reported for ML-KEM-512/768/1024 with a single unverified ciphertext **v coordinate**, against deliberately faulty comparison simulations built on kyber-py. The identifiability theorem depends on a stated regularity assumption; recovery costs are empirical and key-dependent. An unchecked u coordinate is not covered by that single-v result. This lab does not reproduce the recovery or show a break of correctly implemented ML-KEM.

## How to Run Locally

```bash
npm install
npm run dev        # http://localhost:5173/crypto-lab-kem-trap/
npm run build      # production build to dist/
npm run preview    # serve the production build
```

## Build & Verify

- **73 unit tests** (Vitest) across eight files, run in CI before deploy:
  - `src/__tests__/mlkem.test.ts` — round-trips, FIPS 203 lengths, implicit-rejection (never throws on a wrong-but-well-formed ciphertext), and **3 deterministic known-answer vectors** pinned to the library reference (`src/kem/vectors.ts`).
  - `src/__tests__/malformed.test.ts` — the MAL-BIND exhibit (act 6): the two collisions on real ML-KEM-768, the §7.3 hash check, the public-key-binding fix, and an **official NIST ACVP ML-KEM-768 known-answer vector** (`src/kem/acvp-vectors.ts`) reproduced by both the reference and this lab's own FO reconstruction.
  - `src/__tests__/fo-transform.test.ts` — the transparent FO reconstruction checked **byte-for-byte against the reference `decapsulate`** across valid and tampered ciphertexts, plus `m'` recovery and `J(z‖c)` = SHAKE256(z‖c) verification.
  - `src/__tests__/callers.test.ts` — SAFE uniform rejection + confirmation, BROKEN fail-open on stale buffers, the oracle distinguisher, provenance, and the confirmation-MAC fix (verifies for the intended party, fails for the wrong one).
  - `src/__tests__/comparison-model.test.ts` — the schematic tail mutation passes only the deliberately truncated comparison, while a changed checked byte fails both.
  - `src/__tests__/util.test.ts` — byte and encoding helper checks.
  - `src/challenge/stale-buffer.test.ts` — the Challenge game: fixed values computed with other tools (`python/fixtures/stale-buffer.json`), each win condition, each limit and each explanation.
- **Python kit:** `npm run test:python` runs 17 tests. They compare the kit's ML-KEM-768 with NIST ACVP examples and play the starter, the solution and two weakened copies of it.
- **Deliberate mistakes:** `npm run test:challenge-mutations` puts 70 mistakes into the Challenge game, one at a time, and requires the named test to notice each one. The results are in `mutation-evidence-challenge.json`.
- **Challenge in the browser:** `e2e/challenge.spec.ts` runs the programs on the page and checks the late loading, the links and the accessibility of the panel.
- **Coverage gate:** `npm run test:coverage` enforces thresholds on the cryptographic layer (`src/kem/**`), where correctness is the point — currently **98% statements / 94% branches / 96% functions / 98% lines**, gated at 95/90/95/95. The UI is covered by the e2e suites instead.
- **Accessibility gate:** `@axe-core/playwright` scans the production build for zero WCAG 2.1 A/AA violations in **both** themes and in **both** a clean and a tampered (ALARM/REJECT) state (`e2e/a11y.spec.ts`); progressively-hidden content is revealed before scanning. A single consolidated live region and `prefers-reduced-motion` support round out the accessibility work.
- **Cross-browser smoke:** `e2e/smoke.spec.ts` runs on **Chromium, Firefox, WebKit, and a mobile viewport** — asserting the valid / bit-flipped / length-corrupted flows, that the three verdict states (ACCEPT / REJECT / ALARM) stay visually *and* textually distinct in both themes, and that a scenario permalink restores state.
- **Lint + bundle budget:** ESLint (typescript-eslint) and a gzip bundle budget both run in CI. The GitHub Pages deploy is blocked on any regression across all of the above.

```bash
npm test                       # 17 kit tests and 73 unit tests, including official ACVP KATs
npm run build && npm run test:a11y   # a11y gate, both themes
```

## Performance

All operations are a single ML-KEM-768 KeyGen/Encaps/Decaps (sub-millisecond each) plus small hashes; every panel re-renders synchronously on interaction with no perceptible delay. The JavaScript of the first paint sits just under **28 kB gzipped**, enforced by a **28 kB** CI budget (`npm run bundle-budget`). The Challenge loads later, when a reader comes near it, and its files have their own limits in the same script: 32 kB for the panel and 10 kB for the Python loader.

## Sharing a Scenario

Each tamper state (mutation kind + resident-buffer mode) is serialized into the URL hash, so a specific teaching scenario can be linked and replayed. Use the **Copy scenario link** button, the named presets (Valid / Single bit flip / Length corruption), or hand-write a link like `…/#m=flip.512.3&r=previous`. Keys stay random and are never encoded.

## License

MIT — see [`LICENSE`](./LICENSE).

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Kyber paper.** Joppe W. Bos, Léo Ducas, Eike Kiltz, Tancrède Lepoint, Vadim Lyubashevsky, John M. Schanck, Peter Schwabe, Gregor Seiler and Damien Stehlé. CRYSTALS - Kyber: A CCA-Secure Module-Lattice-Based KEM. 2018 IEEE European Symposium on Security and Privacy (EuroS&P), IEEE, 2018, pp. 353-367. [doi:10.1109/EuroSP.2018.00032](https://doi.org/10.1109/EuroSP.2018.00032). Introduces Kyber, the module-lattice KEM that FIPS 203 standardizes as ML-KEM: it builds a CPA-secure public-key encryption scheme and applies a variant of the Fujisaki-Okamoto transform to obtain a CCA-secure KEM, the decrypt, re-encrypt and compare step that Panel 1 walks through.
- **ML-KEM specification.** National Institute of Standards and Technology (US). Module-lattice-based key-encapsulation mechanism standard. FIPS 203, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). The defining algorithm, encoding and decapsulation specification.
- **NIST recommendations for using KEMs.** Gorjan Alagic, Elaine Barker, Lily Chen, Dustin Moody, Angela Robinson, Hamilton Silberg and Noah Waller. Recommendations for Key-Encapsulation Mechanisms. NIST Special Publication 800-227, National Institute of Standards and Technology, 2025. [doi:10.6028/NIST.SP.800-227](https://doi.org/10.6028/NIST.SP.800-227). Describes what a KEM is and what it is used for, and gives NIST's recommendations for implementing and using one securely. The security-property matrix cites its sections in four of its six rows, and the Challenge card links it.
- **Side-channel plaintext-checking oracle attacks.** Prasanna Ravi, Sujoy Sinha Roy, Anupam Chattopadhyay and Shivam Bhasin. Generic Side-channel attacks on CCA-secure lattice-based PKE and KEMs. IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES), 2020(3), 2020, pp. 307-335. [doi:10.46586/tches.v2020.i3.307-335](https://doi.org/10.46586/tches.v2020.i3.307-335). Turns electromagnetic leakage from decapsulation into a plaintext-checking oracle, which reveals the binary information about the decryption result that an IND-CCA KEM normally hides, and recovers the complete secret key of six CCA-secure lattice-based schemes on an ARM Cortex-M4 (pqm4) within minutes. Panel 4 shows a caller handing out the same kind of oracle through its failure messages, and the panel's December 2026 research note covers a newer physical side-channel version.
- **Timing attack on Fujisaki-Okamoto decapsulation.** Qian Guo, Thomas Johansson and Alexander Nilsson. A Key-Recovery Timing Attack on Post-quantum Primitives Using the Fujisaki-Okamoto Transformation and Its Application on FrodoKEM. Advances in Cryptology (CRYPTO), 2020, pp. 359-386. [doi:10.1007/978-3-030-56880-1_13](https://doi.org/10.1007/978-3-030-56880-1_13). A key-recovery timing attack on post-quantum schemes that use the Fujisaki-Okamoto transformation, applied to FrodoKEM: the timing tell that Panel 4's verbose caller models as a different code path.
- **Attacks on the Fujisaki-Okamoto comparison.** Shivam Bhasin, Jan-Pieter D'Anvers, Daniel Heinz, Thomas Pöppelmann and Michiel Van Beirendonck. Attacking and Defending Masked Polynomial Comparison for Lattice-Based Cryptography. IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES), 2021(3), 2021, pp. 334-359. [doi:10.46586/tches.v2021.i3.334-359](https://doi.org/10.46586/tches.v2021.i3.334-359). Attacks two published masked designs of the comparison that the Fujisaki-Okamoto transform needs, with first-order side-channel attacks and, for the higher-order design, a collision attack that needs no side-channel information, and proposes a leakage test for the re-encryption step. Panel 1's research update, a comparison that skips a byte, is a different flaw in the same step.
- **Binding properties of KEMs.** Cas Cremers, Alexander Dax and Niklas Medinger. Keeping Up with the KEMs: Stronger Security Notions for KEMs and Automated Analysis of KEM-based Protocols. ACM SIGSAC Conference on Computer and Communications Security (CCS), ACM, 2024, pp. 1046-1060. [doi:10.1145/3658644.3670283](https://doi.org/10.1145/3658644.3670283). Introduces binding properties for KEMs, which formalize in which sense a KEM's outputs uniquely determine other values, identifies re-encapsulation attacks, and finds with the Tamarin prover that the key exchange of the original Kyber paper needs stronger properties from the KEM than were proven there. Panel 6's MAL-BIND-K-CT and MAL-BIND-K-PK are binding properties of this kind, which ML-KEM lacks against a maliciously built key.
- **KyberSlash timing attacks.** Daniel J. Bernstein, Karthikeyan Bhargavan, Shivam Bhasin, Anupam Chattopadhyay, Tee Kiah Chia, Matthias J. Kannwischer, Franziskus Kiefer, Thales Bandiera Paiva, Prasanna Ravi and Goutam Tamvada. KyberSlash: Exploiting secret-dependent division timings in Kyber implementations. IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES), 2025(2), 2025, pp. 209-234. [doi:10.46586/tches.v2025.i2.209-234](https://doi.org/10.46586/tches.v2025.i2.209-234). Two timing vulnerabilities in several Kyber implementations, the official reference code among them, that recover secret keys within minutes to hours on a Raspberry Pi 2 and an Arm Cortex-M4; the maintainers patched them. The security-property matrix names this attack and links the KyberSlash lab; this lab does not reproduce it.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [KyberSlash](https://systemslibrarian.github.io/crypto-lab-kyberslash/)
- [Commit Gate](https://systemslibrarian.github.io/crypto-lab-commit-gate/)

<!-- END GENERATED RELATED DEMOS -->
