/**
 * Challenge game: read a note that Bob seals for Alice, by changing the ciphertext on her connection.
 *
 * Every game makes a new key pair for Bob, a session of an earlier visitor, a session of Alice and
 * a secret note, all with the lab's own ML-KEM-768 and caller code. In the first exercise Bob runs
 * the lab's BROKEN caller, with one output buffer that stays the same from call to call. In the
 * second exercise he runs the SAFE caller. The student's program can open its own connections to
 * Bob and can replace Alice's ciphertext once. The two callers decide what Bob does with every
 * ciphertext. Nothing here re-implements them, and no key of Bob is ever given out.
 */

import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
  brokenReceiver,
  deriveSessionKey,
  safeReceiver,
  senderHello,
  type FfiBuffer,
  type ReceiverOutcome,
  type SenderHello,
} from '../kem/callers.ts';
import { decapsulateTraced } from '../kem/fo-transform.ts';
import { keygen } from '../kem/mlkem.ts';
import type { MlKemKeyPair } from '../kem/types.ts';
import { toHex } from '../kem/util.ts';

/** The caller that Bob runs around Decaps. */
export type Caller = 'broken' | 'safe';

/** The note, the greeting and every nonce have this length. */
export const NOTE_BYTES = 16;
/** Bob answers this many ciphertexts in one game, on both connections together. */
export const HANDSHAKE_LIMIT = 8;
/** info() and encapsulate() are free, up to this many calls together. */
export const PUBLIC_LIMIT = 16;
/** The longest ciphertext that a program may send. A genuine one has 1088 bytes. */
export const CIPHERTEXT_LIMIT = 2048;
/** Bob sends this to everyone who opens a connection of their own. It is public. */
export const GREETING = new TextEncoder().encode('Welcome, visitor');

const NOTE_LABEL = new TextEncoder().encode('kem-trap/note-v1');

/** Everything that one game draws fresh, apart from the nonces and the student's own sessions. */
export interface Conversation {
  readonly bob: MlKemKeyPair;
  /** The visitor who was served just before the game starts. */
  readonly earlier: SenderHello;
  readonly alice: SenderHello;
  /** The 16 secret bytes that Bob sends to Alice. */
  readonly note: Uint8Array;
}

const randomBytes = (length: number): Uint8Array => crypto.getRandomValues(new Uint8Array(length));

export function newConversation(): Conversation {
  const bob = keygen();
  return {
    bob,
    earlier: senderHello(bob.publicKey),
    alice: senderHello(bob.publicKey),
    note: randomBytes(NOTE_BYTES),
  };
}

/** What Bob sends back. Without a session there is no nonce and nothing sealed. */
export interface Reply {
  readonly text: string;
  readonly nonce: Uint8Array;
  readonly sealed: Uint8Array;
}

/** Seal 16 bytes: XOR with the first 16 bytes of HMAC-SHA256(session key, label ‖ nonce). */
export function seal(sessionKey: Uint8Array, nonce: Uint8Array, message: Uint8Array): Uint8Array {
  const pad = hmac(sha256, sessionKey, Uint8Array.from([...NOTE_LABEL, ...nonce]));
  return message.map((byte, index) => byte ^ pad[index]!);
}

/** Bob: one key pair, one caller and, for the BROKEN caller, one output buffer that nobody clears. */
export class Bob {
  readonly #caller: Caller;
  readonly #secretKey: Uint8Array;
  readonly #nonce: () => Uint8Array;
  readonly #buffer: FfiBuffer = { bytes: randomBytes(32), wasWritten: false };

  constructor(caller: Caller, secretKey: Uint8Array, nonce: () => Uint8Array = () => randomBytes(NOTE_BYTES)) {
    this.#caller = caller;
    this.#secretKey = secretKey;
    this.#nonce = nonce;
  }

  /** One ciphertext arrives with a confirmation tag. The lab's own caller decides what happens. */
  receive(ciphertext: Uint8Array, hello: SenderHello): ReceiverOutcome {
    if (this.#caller === 'safe') return safeReceiver(hello, ciphertext, this.#secretKey, hello.sharedSecret);
    this.#buffer.wasWritten = false;
    return brokenReceiver(this.#buffer, ciphertext, this.#secretKey, hello.sharedSecret);
  }

  /** The answer that goes over the wire. It is sealed only when Bob believes that he has a session. */
  reply(outcome: ReceiverOutcome, ciphertext: Uint8Array, message: Uint8Array): Reply {
    const { text } = outcome.externalResponse;
    if (!outcome.sessionEstablished) return { text, nonce: new Uint8Array(0), sealed: new Uint8Array(0) };
    const nonce = this.#nonce();
    return { text, nonce, sealed: seal(deriveSessionKey(outcome.sessionKeyedOn, ciphertext), nonce, message) };
  }
}

/** The one ciphertext that the program put on Alice's connection, and what Bob's caller made of it. */
export interface Replacement {
  readonly ciphertext: Uint8Array;
  readonly outcome: ReceiverOutcome;
}

export interface NoteEvaluation {
  /** The returned bytes are the note that Bob sealed for Alice. */
  readonly noteRead: boolean;
  /** Decaps refused the replacement: its return code was not 0. */
  readonly decapsRefused: boolean;
  readonly won: boolean;
}

/** Judge one answer and state each win condition separately. */
export function evaluateNote(answer: Uint8Array, note: Uint8Array, replacement?: Replacement): NoteEvaluation {
  const noteRead = toHex(answer) === toHex(note);
  const decapsRefused = replacement !== undefined && replacement.outcome.cryptoResult.returnCode !== 0;
  return { noteRead, decapsRefused, won: noteRead && decapsRefused };
}

/** Say what happened in plain words, naming the first thing that went wrong. */
export function explainNote(
  result: NoteEvaluation,
  conversation: Conversation,
  replacement?: Replacement,
): { readonly title: string; readonly detail: string } {
  if (replacement === undefined) {
    return {
      title: 'You did not use Alice’s connection',
      detail: 'Your program never called oracle.replace_alice(ciphertext). Bob sends the note only as an answer to that call.',
    };
  }
  const { ciphertext, outcome } = replacement;
  const { bob, alice } = conversation;
  if (result.won) {
    const safe = safeReceiver(alice, ciphertext, bob.secretKey, alice.sharedSecret);
    return {
      title: 'You read Alice’s note',
      detail: `Decaps refused your ciphertext of ${ciphertext.length} bytes: return code ${outcome.cryptoResult.returnCode}, and nothing was written. The BROKEN caller dropped that code and made the session key from the bytes that were still in the buffer. You knew them. To the same ciphertext the SAFE caller answers “${safe.externalResponse.text}”.`,
    };
  }
  if (result.noteRead) {
    return {
      title: 'Read, but not through the dropped return code',
      detail: 'Your answer is the note, but Decaps took the ciphertext that you put on Alice’s connection: its return code was 0. You opened an ordinary session in her place. That is possible because a KEM does not say who is calling. This game asks for a ciphertext that Decaps refuses.',
    };
  }
  if (!outcome.sessionEstablished) {
    return {
      title: 'The SAFE caller sent no note',
      detail: `Bob answered “${outcome.externalResponse.text}”. He gives this same answer to every ciphertext that he cannot confirm. There was nothing to open, so your answer was a guess: 1 chance in 2^128.`,
    };
  }
  if (result.decapsRefused) {
    return {
      title: 'That was not the key Bob used',
      detail: 'Decaps refused your ciphertext, and Bob dropped the return code. So he made the session key from the bytes that were already in his buffer. Ask yourself which secret Decaps wrote there last. Then check that you made the key with the ciphertext that you sent, not with Alice’s.',
    };
  }
  if (toHex(ciphertext) === toHex(alice.ciphertext)) {
    return {
      title: 'Bob used the secret that he shares with Alice',
      detail: 'You passed on Alice’s ciphertext without a change. Decaps gave Bob the secret that Alice has too, and you do not know it.',
    };
  }
  if (decapsulateTraced(ciphertext, bob.secretKey).implicitReject) {
    return {
      title: 'Implicit rejection hid the key',
      detail: 'Your ciphertext has the right length, 1088 bytes, so Decaps took it. It was not made by an honest encapsulation, so Decaps returned the implicit-rejection secret J(z‖c). It depends on z, a secret part of Bob’s private key. Nobody outside can compute it.',
    };
  }
  return {
    title: 'You opened a session of your own',
    detail: 'You put a ciphertext from oracle.encapsulate() on Alice’s connection. Decaps took it and returned 0, so there was no refusal that Bob could ignore. This game asks for a ciphertext that Decaps refuses. Your answer is not the note either.',
  };
}

function readNothing(argument: unknown, method: string): void {
  const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
  if (!empty) throw new Error(`Call oracle.${method}() with nothing between the parentheses.`);
}

function readCiphertext(argument: unknown, method: string): Uint8Array {
  if (!(argument instanceof Uint8Array)) {
    throw new Error(`oracle.${method}(ciphertext) needs one value of type bytes. A ciphertext that you change must stay bytes: bytes(...) turns a list of numbers into bytes.`);
  }
  if (argument.length > CIPHERTEXT_LIMIT) {
    throw new Error(`oracle.${method}(ciphertext) takes at most ${CIPHERTEXT_LIMIT} bytes, but you sent ${argument.length}.`);
  }
  return argument;
}

function readAnswer(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new Error(`recover(oracle) must return Alice’s note as ${NOTE_BYTES} bytes (type bytes), not as text, a number or a list.`);
  }
  if (raw.length !== NOTE_BYTES) {
    throw new Error(`recover(oracle) must return exactly ${NOTE_BYTES} bytes, but it returned ${raw.length}.`);
  }
  return raw;
}

export interface StaleBufferOptions {
  /** Fixed values for tests. Real games always draw new ones. */
  readonly conversation?: Conversation;
  readonly encapsulate?: () => SenderHello;
  readonly nonce?: () => Uint8Array;
}

/** One fresh game for the browser Challenge. */
export function createStaleBufferChallenge(caller: Caller, options: StaleBufferOptions = {}): StudentGame<Uint8Array> {
  const conversation = options.conversation ?? newConversation();
  const { bob: keys, earlier, alice, note } = conversation;
  const bob = new Bob(caller, keys.secretKey, options.nonce);
  bob.receive(earlier.ciphertext, earlier);

  /** Ciphertexts from encapsulate(), each with the confirmation tag that belongs to it. */
  const own = new Map<string, SenderHello>();
  let replacement: Replacement | undefined;

  return createBudgetedGame<Uint8Array>({
    budget: HANDSHAKE_LIMIT,
    publicLimit: PUBLIC_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          readNothing(argument, 'info');
          return { alice_ciphertext: alice.ciphertext, greeting: GREETING };
        },
      },
      encapsulate: {
        counted: false,
        run(argument: unknown): WireValue {
          readNothing(argument, 'encapsulate');
          const hello = options.encapsulate?.() ?? senderHello(keys.publicKey);
          own.set(toHex(hello.ciphertext), hello);
          return { ciphertext: hello.ciphertext, shared_secret: hello.sharedSecret };
        },
      },
      connect: {
        counted: true,
        run(argument: unknown): WireValue {
          const ciphertext = readCiphertext(argument, 'connect');
          const outcome = bob.receive(ciphertext, own.get(toHex(ciphertext)) ?? alice);
          return { ...bob.reply(outcome, ciphertext, GREETING) };
        },
      },
      replace_alice: {
        counted: true,
        run(argument: unknown): WireValue {
          const ciphertext = readCiphertext(argument, 'replace_alice');
          if (replacement) throw new Error('Alice opens one connection per game, so oracle.replace_alice(ciphertext) works only once.');
          const outcome = bob.receive(ciphertext, alice);
          replacement = { ciphertext: ciphertext.slice(), outcome };
          return { ...bob.reply(outcome, ciphertext, note) };
        },
      },
    },
    parseResult: readAnswer,
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateNote(answer, note, replacement);
      return {
        won: result.won,
        ...explainNote(result, conversation, replacement),
        record: {
          caller,
          returned_note: toHex(answer),
          note: toHex(note),
          note_read: result.noteRead,
          decaps_refused: result.decapsRefused,
          replacement_length: replacement ? replacement.ciphertext.length : null,
          return_code: replacement ? replacement.outcome.cryptoResult.returnCode : null,
          bob_answered: replacement ? replacement.outcome.externalResponse.text : null,
        },
      };
    },
  });
}
