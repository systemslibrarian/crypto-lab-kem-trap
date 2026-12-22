// @vitest-environment node
import { readFileSync } from 'node:fs';
import type { StudentGame, StudentOutcome } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { confirmationTag, deriveSessionKey, senderHello, type SenderHello } from '../kem/callers.ts';
import { toHex } from '../kem/util.ts';
import {
  Bob,
  CIPHERTEXT_LIMIT,
  GREETING,
  HANDSHAKE_LIMIT,
  NOTE_BYTES,
  PUBLIC_LIMIT,
  createStaleBufferChallenge,
  evaluateNote,
  explainNote,
  newConversation,
  seal,
  type Caller,
  type Conversation,
  type Replacement,
  type Reply,
} from './stale-buffer.ts';

/** NIST's published examples, and values computed from them with kyber-py, cryptography and hashlib. */
const fixture = (JSON.parse(
  readFileSync(new URL('../../python/fixtures/stale-buffer.json', import.meta.url), 'utf8'),
) as { game: Record<string, string> }).game;

const bytes = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const value = (name: string): Uint8Array => bytes(fixture[name]!);

const bobSecretKey = value('bob_secret_key');
const bobPublicKey = bobSecretKey.slice(1152, 2336);
const NOTE = value('note');
const MINE: SenderHello = {
  ciphertext: value('my_ciphertext'),
  sharedSecret: value('my_shared_secret'),
  sessionKey: value('own_session_key'),
  confirmTag: confirmationTag(value('own_session_key'), value('my_ciphertext')),
};
const fixed: Conversation = {
  bob: { publicKey: bobPublicKey, secretKey: bobSecretKey },
  earlier: senderHello(bobPublicKey, value('earlier_message')),
  alice: senderHello(bobPublicKey, value('alice_message')),
  note: NOTE,
};
const CUT = fixed.alice.ciphertext.slice(0, -1);
const FLIPPED = fixed.alice.ciphertext.slice();
FLIPPED[0]! ^= 1;

const fixedGame = (caller: Caller = 'broken'): StudentGame<Uint8Array> => createStaleBufferChallenge(caller, {
  conversation: fixed,
  encapsulate: () => MINE,
  nonce: () => value('nonce'),
});

type Info = { alice_ciphertext: Uint8Array; greeting: Uint8Array };
type Pair = { ciphertext: Uint8Array; shared_secret: Uint8Array };
const info = async (game: StudentGame<Uint8Array>): Promise<Info> => await game.oracles.info!([]) as unknown as Info;
const pair = async (game: StudentGame<Uint8Array>): Promise<Pair> => await game.oracles.encapsulate!([]) as unknown as Pair;
const connect = async (game: StudentGame<Uint8Array>, ciphertext: Uint8Array): Promise<Reply> =>
  await game.oracles.connect!(ciphertext) as unknown as Reply;
const replaceAlice = async (game: StudentGame<Uint8Array>, ciphertext: Uint8Array): Promise<Reply> =>
  await game.oracles.replace_alice!(ciphertext) as unknown as Reply;
const open = (secret: Uint8Array, ciphertext: Uint8Array, reply: Reply): Uint8Array =>
  seal(deriveSessionKey(secret, ciphertext), reply.nonce, reply.sealed);

const cut = (ciphertext: Uint8Array): Uint8Array => ciphertext.slice(0, -1);
const flip = (ciphertext: Uint8Array): Uint8Array => ciphertext.map((byte, index) => (index === 0 ? byte ^ 1 : byte));

/** The worked attack. `change` and `ownSession` remove one of its two ideas. */
async function attack(game: StudentGame<Uint8Array>, change = cut, ownSession = true): Promise<StudentOutcome> {
  const { alice_ciphertext: alice } = await info(game);
  const mine = await pair(game);
  if (ownSession) await connect(game, mine.ciphertext);
  const changed = change(alice);
  const reply = await replaceAlice(game, changed);
  const answer = reply.sealed.length === 0 ? new Uint8Array(NOTE_BYTES) : open(mine.shared_secret, changed, reply);
  return game.finish(game.parseResult(answer));
}

describe('stale buffer Challenge', () => {
  it('pins the limits and the values that info() and encapsulate() give out', async () => {
    expect([NOTE_BYTES, HANDSHAKE_LIMIT, PUBLIC_LIMIT, CIPHERTEXT_LIMIT]).toEqual([16, 8, 16, 2048]);
    expect(new TextDecoder().decode(GREETING)).toBe(fixture.greeting);
    const game = fixedGame();
    expect(await info(game)).toEqual({ alice_ciphertext: value('alice_ciphertext'), greeting: GREETING });
    expect(await pair(game)).toEqual({ ciphertext: MINE.ciphertext, shared_secret: MINE.sharedSecret });
  });

  it('reproduces the independently computed values, and the BROKEN caller keys on what was in the buffer', async () => {
    expect(toHex(fixed.alice.sharedSecret)).toBe(fixture.alice_shared_secret);
    expect(toHex(fixed.alice.confirmTag)).toBe(fixture.alice_tag);
    expect(toHex(fixed.earlier.sharedSecret)).toBe(fixture.earlier_shared_secret);
    const text = 'session established';
    const nonce = value('nonce');

    const game = fixedGame();
    expect(await connect(game, MINE.ciphertext)).toEqual({ text, nonce, sealed: value('own_sealed_greeting') });
    expect(await replaceAlice(game, CUT)).toEqual({ text, nonce, sealed: value('cut_sealed_note') });
    expect(await game.finish(NOTE)).toMatchObject({ won: true, title: 'You read Alice’s note' });

    const changed = fixedGame();
    await connect(changed, MINE.ciphertext);
    expect(await replaceAlice(changed, FLIPPED)).toEqual({ text, nonce, sealed: value('flipped_sealed_note') });
  });

  it('starts with the secret of an earlier visitor in the buffer', async () => {
    const game = fixedGame();
    const reply = await replaceAlice(game, CUT);
    expect(open(fixed.earlier.sharedSecret, CUT, reply)).toEqual(NOTE);
    expect(open(MINE.sharedSecret, CUT, reply)).not.toEqual(NOTE);
  });

  it('is won by the attack in fresh games, and not without either of its two ideas', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      expect(await attack(createStaleBufferChallenge('broken'))).toMatchObject({ won: true, title: 'You read Alice’s note' });
      expect(await attack(createStaleBufferChallenge('broken'), flip)).toMatchObject({ won: false, title: 'Implicit rejection hid the key' });
      expect(await attack(createStaleBufferChallenge('broken'), cut, false)).toMatchObject({ won: false, title: 'That was not the key Bob used' });
    }
  });

  it('gives nothing to open when Bob runs the SAFE caller', async () => {
    const nothing = { text: 'handshake failed', nonce: new Uint8Array(0), sealed: new Uint8Array(0) };
    const game = createStaleBufferChallenge('safe');
    const { alice_ciphertext: alice } = await info(game);
    const mine = await pair(game);
    // An honest session of one's own still works, so Bob is not simply refusing everybody.
    expect(open(mine.shared_secret, mine.ciphertext, await connect(game, mine.ciphertext))).toEqual(GREETING);
    for (const changed of [cut(alice), flip(alice), new Uint8Array(0), new Uint8Array(1088)]) {
      expect(await connect(game, changed)).toEqual(nothing);
    }
    expect(await replaceAlice(game, mine.ciphertext)).toEqual(nothing); // Alice's tag does not fit it
    expect(await attack(createStaleBufferChallenge('safe'))).toMatchObject({ won: false, title: 'The SAFE caller sent no note' });
  });

  it('draws new keys, sessions, notes and nonces every time', async () => {
    const [first, second] = [newConversation(), newConversation()];
    for (const read of [
      (c: Conversation) => c.bob.secretKey,
      (c: Conversation) => c.earlier.sharedSecret,
      (c: Conversation) => c.alice.sharedSecret,
      (c: Conversation) => c.note,
    ]) expect(toHex(read(first))).not.toBe(toHex(read(second)));
    expect(toHex(first.earlier.ciphertext)).not.toBe(toHex(first.alice.ciphertext));
    expect(first.note).toHaveLength(NOTE_BYTES);

    const game = createStaleBufferChallenge('broken');
    const [one, two] = [await pair(game), await pair(game)];
    expect(toHex(one.ciphertext)).not.toBe(toHex(two.ciphertext));
    // The same ciphertext on the same buffer gives the same session key. A new nonce hides the message again.
    const { alice_ciphertext: alice } = await info(game);
    const [once, again] = [await connect(game, cut(alice)), await connect(game, cut(alice))];
    expect(once.nonce).toHaveLength(NOTE_BYTES);
    expect(toHex(once.nonce)).not.toBe(toHex(again.nonce));
    expect(toHex(once.sealed)).not.toBe(toHex(again.sealed));
  });

  it('starts with random bytes in a buffer that no call has written', () => {
    const keyedOn = (): string => toHex(new Bob('broken', bobSecretKey).receive(CUT, fixed.alice).sessionKeyedOn);
    expect(keyedOn()).not.toBe(keyedOn());
  });

  it('needs the note and a ciphertext that Decaps refused, each on its own', async () => {
    const received = (ciphertext: Uint8Array): Replacement =>
      ({ ciphertext, outcome: new Bob('broken', bobSecretKey).receive(ciphertext, fixed.alice) });
    const wrong = NOTE.slice();
    wrong[15]! ^= 1;
    expect(evaluateNote(NOTE, NOTE, received(CUT))).toEqual({ noteRead: true, decapsRefused: true, won: true });
    expect(evaluateNote(wrong, NOTE, received(CUT))).toEqual({ noteRead: false, decapsRefused: true, won: false });
    expect(evaluateNote(NOTE, NOTE, received(MINE.ciphertext))).toEqual({ noteRead: true, decapsRefused: false, won: false });
    expect(evaluateNote(NOTE, NOTE)).toEqual({ noteRead: true, decapsRefused: false, won: false });

    // An ordinary session of one's own on Alice's connection opens the note, and it is still not a win.
    const own = createStaleBufferChallenge('broken');
    const mine = await pair(own);
    const answer = open(mine.shared_secret, mine.ciphertext, await replaceAlice(own, mine.ciphertext));
    expect(await own.finish(answer)).toMatchObject({ won: false, title: 'Read, but not through the dropped return code' });

    // A refused ciphertext on one's own connection is not one on Alice's.
    const idle = fixedGame();
    await connect(idle, CUT);
    expect(await idle.finish(NOTE)).toMatchObject({ won: false, title: 'You did not use Alice’s connection' });
  });

  it('counts every wrong length as refused, also one byte more and nothing at all', async () => {
    for (const change of [(c: Uint8Array) => Uint8Array.from([...c, 0]), () => new Uint8Array(0), () => new Uint8Array(CIPHERTEXT_LIMIT)]) {
      expect(await attack(fixedGame(), change)).toMatchObject({ won: true });
    }
  });

  it('names the first thing that went wrong in plain words', () => {
    const wrong = new Uint8Array(NOTE_BYTES);
    const explain = (answer: Uint8Array, ciphertext?: Uint8Array, caller: Caller = 'broken'): string => {
      const replacement = ciphertext && { ciphertext, outcome: new Bob(caller, bobSecretKey).receive(ciphertext, fixed.alice) };
      const { title, detail } = explainNote(evaluateNote(answer, NOTE, replacement), fixed, replacement);
      return `${title}: ${detail}`;
    };
    expect(explain(NOTE, CUT)).toMatch(/^You read Alice’s note: .*1087 bytes: return code -1, .*the SAFE caller answers “handshake failed”/);
    expect(explain(NOTE)).toMatch(/^You did not use Alice’s connection: .*replace_alice/);
    expect(explain(NOTE, MINE.ciphertext)).toMatch(/^Read, but not through the dropped return code: .*return code was 0.*ordinary session/);
    expect(explain(wrong, CUT, 'safe')).toMatch(/^The SAFE caller sent no note: .*“handshake failed”.*1 chance in 2\^128/);
    expect(explain(wrong, FLIPPED, 'safe')).toMatch(/^The SAFE caller sent no note: /);
    expect(explain(wrong, CUT)).toMatch(/^That was not the key Bob used: .*which secret Decaps wrote there last/);
    expect(explain(wrong, fixed.alice.ciphertext)).toMatch(/^Bob used the secret that he shares with Alice: .*without a change/);
    expect(explain(wrong, fixed.alice.ciphertext, 'safe')).toMatch(/^Bob used the secret that he shares with Alice: /);
    expect(explain(wrong, FLIPPED)).toMatch(/^Implicit rejection hid the key: .*1088 bytes.*J\(z‖c\)/);
    expect(explain(wrong, MINE.ciphertext)).toMatch(/^You opened a session of your own: .*no refusal that Bob could ignore/);
  });

  it('stops the game on a wrong type, a wrong size or a second use of Alice’s connection', async () => {
    const stops = async (method: string, argument: unknown, message: RegExp): Promise<void> => {
      const game = fixedGame();
      await expect(game.oracles[method]!(argument)).rejects.toThrow(message);
      await expect(game.oracles.info!([])).rejects.toThrow(/ended/);
    };
    await stops('info', 'x', /oracle\.info\(\) with nothing between/);
    await stops('encapsulate', MINE.ciphertext, /oracle\.encapsulate\(\) with nothing between/);
    // Python's None and an empty list count as no argument. The kit decides the same.
    for (const wrong of [0, false, '', new Uint8Array(0), {}, [null, null], [[]]]) await stops('info', wrong, /with nothing between/);
    for (const nothing of [null, []]) {
      const lenient = fixedGame();
      await expect(lenient.oracles.info!(nothing)).resolves.toHaveProperty('greeting');
      await expect(lenient.oracles.encapsulate!(nothing)).resolves.toHaveProperty('shared_secret');
    }
    for (const method of ['connect', 'replace_alice']) {
      for (const wrong of [[], 'text', 7, [1, 2, 3], [CUT, CUT], null]) await stops(method, wrong, /needs one value of type bytes/);
      await stops(method, new Uint8Array(CIPHERTEXT_LIMIT + 1), /at most 2048 bytes, but you sent 2049/);
    }
    const twice = fixedGame();
    await replaceAlice(twice, CUT);
    await expect(replaceAlice(twice, CUT)).rejects.toThrow(/works only once/);

    const game = fixedGame();
    expect(game.parseResult(NOTE)).toBe(NOTE);
    for (const wrong of ['0'.repeat(16), 7, null, Array(16).fill(0), { message: NOTE, tag: NOTE }]) {
      expect(() => game.parseResult(wrong)).toThrow(/as 16 bytes \(type bytes\)/);
    }
    for (const length of [0, 15, 17]) expect(() => game.parseResult(new Uint8Array(length))).toThrow(`returned ${length}`);
  });

  it('allows 8 ciphertexts on both connections together, and 16 free calls', async () => {
    const busy = fixedGame();
    await replaceAlice(busy, CUT);
    for (let call = 1; call < HANDSHAKE_LIMIT; call += 1) await connect(busy, CUT);
    await expect(connect(busy, CUT)).rejects.toThrow(/allows 8 oracle calls/);

    const free = fixedGame();
    for (let call = 0; call < PUBLIC_LIMIT / 2; call += 1) { await info(free); await pair(free); }
    await expect(info(free)).rejects.toThrow(/at most 16 calls/);
  });

  it('records what happened, after the game only', async () => {
    const game = fixedGame();
    await connect(game, MINE.ciphertext);
    await replaceAlice(game, CUT);
    const { record } = await game.finish(NOTE);
    expect(record).toEqual({
      caller: 'broken', returned_note: fixture.note, note: fixture.note, note_read: true, decaps_refused: true,
      replacement_length: 1087, return_code: -1, bob_answered: 'session established',
    });
    const idle = await fixedGame('safe').finish(new Uint8Array(NOTE_BYTES));
    expect(idle.record).toMatchObject({ caller: 'safe', decaps_refused: false, replacement_length: null, return_code: null, bob_answered: null });
  });
});
