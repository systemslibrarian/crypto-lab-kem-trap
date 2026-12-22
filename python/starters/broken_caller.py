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
    info = oracle.info()
    alice = info["alice_ciphertext"]
    print("Alice's ciphertext:", len(alice), "bytes, it starts with", alice[:8].hex())
    print("Bob's greeting:", info["greeting"])

    # Anyone can make a ciphertext for Bob together with the secret inside it.
    mine = oracle.encapsulate()
    print("My ciphertext:", len(mine["ciphertext"]), "bytes, my secret:", mine["shared_secret"].hex())

    # TODO: make Bob use a session key that you know, on Alice's connection.
    # Try your changes on your own connection first: reply = oracle.connect(ciphertext).
    # There Bob always seals his greeting, so you can see whether you know his key.
    # For now, Alice's ciphertext goes on to Bob without a change.
    reply = oracle.replace_alice(alice)
    print("Bob answers:", reply["text"])
    if reply["text"] != "session established":
        return secrets.token_bytes(16)  # Bob sent nothing: only a guess is left.
    return open_sealed(session_key(mine["shared_secret"], alice), reply)
