import hashlib
import hmac
import secrets

SESSION_LABEL = b"kem-trap/session-v1"
NOTE_LABEL = b"kem-trap/note-v1"


def session_key(secret: bytes, ciphertext: bytes) -> bytes:
    """The key that Bob makes from a secret and a ciphertext (HKDF-SHA256)."""
    first = hmac.new(bytes(32), secret, hashlib.sha256).digest()
    return hmac.new(first, SESSION_LABEL + ciphertext + b"\x01", hashlib.sha256).digest()


def open_sealed(key: bytes, reply: dict) -> bytes:
    """Open the 16 bytes that Bob sealed with this session key."""
    pad = hmac.new(key, NOTE_LABEL + reply["nonce"], hashlib.sha256).digest()
    return xor(reply["sealed"], pad[:16])


def recover(oracle) -> bytes:
    alice = oracle.info()["alice_ciphertext"]

    # 1. Open an ordinary session. Decaps writes my shared secret into Bob's buffer.
    mine = oracle.encapsulate()
    oracle.connect(mine["ciphertext"])

    # 2. Cut one byte off Alice's ciphertext. Decaps refuses the wrong length and
    #    writes nothing, so my secret stays in the buffer. Bob drops the return code.
    changed = alice[:-1]
    reply = oracle.replace_alice(changed)
    if reply["text"] != "session established":
        return secrets.token_bytes(16)  # The SAFE caller sent nothing: only a guess is left.

    # 3. Bob made his key from my secret and the changed ciphertext. I make the same key.
    return open_sealed(session_key(mine["shared_secret"], changed), reply)
