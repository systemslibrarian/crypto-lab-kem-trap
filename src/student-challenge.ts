import stylesheet from 'crypto-lab-hidden-bit/experiments/style.css?inline';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import { isChallengeLink } from './challenge-link.ts';
import solution from '../python/solutions/broken_caller.py?raw';
import starter from '../python/starters/broken_caller.py?raw';
import {
  CIPHERTEXT_LIMIT,
  HANDSHAKE_LIMIT,
  NOTE_BYTES,
  PUBLIC_LIMIT,
  createStaleBufferChallenge,
} from './challenge/stale-buffer.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(16); }';

const NOTE_SUCCESS = `Success is the share of fresh games you won. A game counts as won only when your ${NOTE_BYTES} bytes are Alice’s note and Decaps refused the ciphertext that you put on her connection. The result is about this lab’s model of a caller that drops a return code. It is not an attack on ML-KEM, and it says nothing about a real product.`;

const INPUT_HINT = `Return Alice’s note as exactly ${NOTE_BYTES} bytes.`;

const API_HINT = 'def recover(oracle) -> bytes. oracle.info() returns a dictionary with "alice_ciphertext" (1088 bytes) and "greeting" (16 bytes). oracle.encapsulate() returns a new "ciphertext" for Bob and the "shared_secret" inside it. oracle.connect(ciphertext) sends a ciphertext on a connection of your own. oracle.replace_alice(ciphertext) sends one on Alice’s connection in place of hers, once per game. Both return Bob’s answer, a dictionary with "text", "nonce" (16 random bytes, new in every answer) and "sealed" (the 16 encrypted bytes). When the text is "handshake failed", the other two are empty.';

const BUDGET = `Bob answers ${HANDSHAKE_LIMIT} ciphertexts per game, on your connections and on Alice’s together. Alice’s connection takes only one. info() and encapsulate() are free, up to ${PUBLIC_LIMIT} calls together. A ciphertext may have any length from 0 to ${CIPHERTEXT_LIMIT} bytes. You get one answer per game.`;

const READING = [
  { href: 'https://doi.org/10.6028/NIST.FIPS.203', label: 'FIPS 203: the ML-KEM standard, with decapsulation and implicit rejection' },
  { href: 'https://doi.org/10.6028/NIST.SP.800-227', label: 'NIST SP 800-227: recommendations for key-encapsulation mechanisms (KEMs)' },
];

export const brokenCaller: StudentExercise<Uint8Array> = {
  id: 'kem-broken-caller',
  label: 'Read the note when Bob drops the return code',
  description:
    'Bob runs the BROKEN caller. He stores the return code of Decaps in a variable and never looks at it. He also uses one output buffer for all connections, one after the other. The output buffer is the 32 bytes of memory where Decaps writes its result.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: NOTE_SUCCESS },
  card: {
    construction:
      'ML-KEM-768 and the BROKEN caller of this lab. Bob makes a session key from two things: the 32 bytes in his output buffer and the ciphertext that arrived. With this key he seals (encrypts) a message of 16 bytes. The starter contains a function for each step: session_key makes the same key, and open_sealed opens a sealed message.',
    game:
      'On your own connections Bob always seals the same public greeting. On Alice’s connection he seals her secret note. Make him use a session key on Alice’s connection that you can compute too, open the note and return it.',
    budget: BUDGET,
    predict:
      'Think of three changes to a ciphertext: flip a bit, add a byte, remove a byte. Before you run anything, write down for each one which 32 bytes will be in Bob’s buffer afterwards.',
    notes: ['Bob’s greeting is public. So on your own connections you can check whether you know his session key.'],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'Leave a secret that you know in the buffer, then send a wrong length',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The program first opens an ordinary session, so Decaps writes a secret that you know into Bob’s buffer. Then it removes one byte from Alice’s ciphertext. In this lab’s model, Decaps refuses a wrong length: it returns -1 and writes nothing. Bob drops this return code and makes the session key from your old secret. Implicit rejection cannot help here, because it happens only when the ciphertext has the right length. With the right length, a flipped bit gives Bob a secret that nobody outside can compute. The SAFE caller checks the length and a confirmation tag before it opens a session, so it sends no note.',
  },
  createGame: () => createStaleBufferChallenge('broken'),
};

export const safeCaller: StudentExercise<Uint8Array> = {
  id: 'kem-safe-caller',
  label: 'Run the same attack against the SAFE caller',
  description:
    'Bob now runs the SAFE caller. He checks the length of every ciphertext and then a confirmation tag. He answers every failure with the same two words.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: NOTE_SUCCESS },
  card: {
    construction:
      'The same ML-KEM-768, the same session key and the same seal, with the SAFE caller of this lab. A confirmation tag is a check value made with the session key. It shows that the sender has the same key. Your own connection sends the right tag for every ciphertext from oracle.encapsulate(). Alice’s connection always sends Alice’s tag.',
    game:
      'You have the same methods as in the first exercise. Run your program from the first exercise here without changing it.',
    budget: BUDGET,
    predict:
      'Before you run, decide what Bob will answer on Alice’s connection. If he sends no note, how often is a guess of 16 random bytes right?',
    notes: ['In this game you can replace only Alice’s ciphertext, not her tag. A tag does not say who is calling either. If you send a ciphertext and a tag of your own, Bob opens an ordinary session with you. That is what happens on your own connections.'],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'The same program, against the SAFE caller',
    prediction: 'No fresh game is won: 0% success. A guess is right with 1 chance in 2^128.',
    explanation:
      'This is the program from the first exercise, unchanged. The SAFE caller refuses the shorter ciphertext before it uses any secret. So there is no session key and no sealed note, and the program can only guess. A flipped bit does not help either: Alice’s tag no longer fits, and Bob’s answer is again “handshake failed”.',
  },
  createGame: () => createStaleBufferChallenge('safe'),
};

export function mountKemTrapChallenge(panel: HTMLElement): StudentWorkspace {
  const style = document.createElement('style'); style.textContent = stylesheet; document.head.append(style);
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [brokenCaller, safeCaller],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Read a secret note that Bob seals for Alice, by changing the ciphertext on her connection.',
    intro:
      'Panel 3 showed a caller that ignores the return code of Decaps and goes on with the bytes in its output buffer. Here you use that mistake yourself, in Python, and measure how often it works. You are on the path between Alice and Bob: you can open connections of your own, and you can replace Alice’s ciphertext once. ML-KEM itself is not broken. Only the code around it is.',
    rules:
      'Every game makes a new key pair for Bob, a new ciphertext from Alice and a new secret note. Bob has just served another visitor, so a secret that you do not know is in his buffer when the game starts. You win a game when two things are true. Your 16 bytes are Alice’s note. And Decaps refused the ciphertext that you put on her connection, so its return code was not 0. The second rule is there because anyone can open an ordinary session with Bob: a KEM does not say who is calling. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with new keys and a new note. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program sent and what Bob answered. Bob’s private key, his buffer and the note are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down which secret Bob’s session key will come from when a bit of the ciphertext is flipped, and when its length is wrong.',
        'Run the starter without changing it. Bob answers “session established”, but you do not win. Explain whose secret he used.',
        'Write the attack, then compare your measured success with your prediction.',
        'Change one bit in your program instead of the length. Explain why you can no longer open the note.',
        'Run your attack against the SAFE caller. Name the two checks that Bob makes before he opens a session.',
      ],
      handIn: 'Hand in your program, your measured success in both exercises and one sentence: which line of the code in panel 3 would you change, and why?',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'kem-trap-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'kem-trap-challenge.json',
  });
}

let workspace: StudentWorkspace | undefined;

/** Mount the panel once. For a Challenge link, also scroll to it, now that it has its height. */
export function openChallenge(section: HTMLElement): void {
  workspace ??= mountKemTrapChallenge(section);
  if (!isChallengeLink()) return;
  if (!location.hash.startsWith('#share=')) history.replaceState(null, '', '#challenge');
  section.scrollIntoView();
}
