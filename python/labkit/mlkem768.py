"""ML-KEM-768 (FIPS 203) in plain Python, for this classroom game only.

It is slow, and its running time depends on secret values, so never use it to protect
anything. The tests compare it with the examples that NIST publishes for ML-KEM.

    keygen()          -> (public_key, secret_key)      1184 and 2400 bytes
    encaps(public_key) -> (ciphertext, shared_secret)  1088 and 32 bytes
    decaps(ciphertext, secret_key) -> shared_secret    always 32 bytes, also for a changed ciphertext
"""

import hashlib
import secrets

Q = 3329
N = 256
K = 3
DU, DV = 10, 4
PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, CIPHERTEXT_BYTES = 1184, 2400, 1088


def _bit_reverse(value):
    return int(f"{value:07b}"[::-1], 2)


# Powers of 17, a 256th root of one mod 3329, in the order that the transform needs.
ZETAS = [pow(17, _bit_reverse(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bit_reverse(i) + 1, Q) for i in range(128)]


def _ntt(poly):
    f = list(poly)
    index, length = 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[index]
            index += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def _inverse_ntt(poly):
    f = list(poly)
    index, length = 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[index]
            index -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]  # 3303 = 1/128 mod Q


def _inner_product(left, right):
    """The sum of the products of two lists of transformed polynomials."""
    out = [0] * N
    for f, g in zip(left, right):
        for i, gamma in enumerate(GAMMAS):
            a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
            out[2 * i] += a0 * b0 + a1 * b1 * gamma
            out[2 * i + 1] += a0 * b1 + a1 * b0
    return [x % Q for x in out]


def _add(*polys):
    return [sum(values) % Q for values in zip(*polys)]


def _encode(poly, bits):
    value = 0
    for coefficient in reversed(poly):
        value = value << bits | coefficient
    return value.to_bytes(32 * bits, "little")


def _decode(data, bits):
    value, mask = int.from_bytes(data, "little"), (1 << bits) - 1
    return [value >> bits * i & mask for i in range(N)]


def _compress(poly, bits):
    return [((x << bits) + Q // 2) // Q & (1 << bits) - 1 for x in poly]


def _decompress(poly, bits):
    return [x * Q + (1 << bits - 1) >> bits for x in poly]


def _parts(data, size):
    return [data[i:i + size] for i in range(0, len(data), size)]


def _matrix_entry(rho, i, j):
    """One public polynomial of the matrix, sampled from the seed rho."""
    size = 840
    while True:
        stream = hashlib.shake_128(rho + bytes([j, i])).digest(size)
        out = []
        for a, b, c in zip(stream[0::3], stream[1::3], stream[2::3]):
            out += [x for x in (a | (b & 15) << 8, b >> 4 | c << 4) if x < Q]
        if len(out) >= N:
            return out[:N]
        size *= 2


def _small_poly(seed, counter):
    """A polynomial with small coefficients from -2 to 2."""
    bits = _decode(hashlib.shake_256(seed + bytes([counter])).digest(128), 4)
    return [((x & 1) + (x >> 1 & 1) - (x >> 2 & 1) - (x >> 3)) % Q for x in bits]


def _g(data):
    digest = hashlib.sha3_512(data).digest()
    return digest[:32], digest[32:]


def _encrypt(public_key, message, randomness):
    t_hat = [_decode(part, 12) for part in _parts(public_key[:1152], 384)]
    rho = public_key[1152:]
    y_hat = [_ntt(_small_poly(randomness, i)) for i in range(K)]
    u = []
    for i in range(K):
        column = [_matrix_entry(rho, j, i) for j in range(K)]
        u.append(_add(_inverse_ntt(_inner_product(column, y_hat)), _small_poly(randomness, K + i)))
    v = _add(_inverse_ntt(_inner_product(t_hat, y_hat)), _small_poly(randomness, 2 * K), _decompress(_decode(message, 1), 1))
    return b"".join(_encode(_compress(poly, DU), DU) for poly in u) + _encode(_compress(v, DV), DV)


def _decrypt(secret_part, ciphertext):
    u = [_decompress(_decode(part, DU), DU) for part in _parts(ciphertext[:960], 320)]
    v = _decompress(_decode(ciphertext[960:], DV), DV)
    s_hat = [_decode(part, 12) for part in _parts(secret_part, 384)]
    product = _inverse_ntt(_inner_product(s_hat, [_ntt(poly) for poly in u]))
    return _encode(_compress([(a - b) % Q for a, b in zip(v, product)], 1), 1)


def keygen(d=None, z=None):
    """A new key pair. The seeds d and z are only for tests."""
    d, z = d or secrets.token_bytes(32), z or secrets.token_bytes(32)
    rho, sigma = _g(d + bytes([K]))
    s_hat = [_ntt(_small_poly(sigma, i)) for i in range(K)]
    e_hat = [_ntt(_small_poly(sigma, K + i)) for i in range(K)]
    t_hat = [_add(_inner_product([_matrix_entry(rho, i, j) for j in range(K)], s_hat), e_hat[i]) for i in range(K)]
    public_key = b"".join(_encode(poly, 12) for poly in t_hat) + rho
    secret_part = b"".join(_encode(poly, 12) for poly in s_hat)
    return public_key, secret_part + public_key + hashlib.sha3_256(public_key).digest() + z


def encaps(public_key, message=None):
    """A ciphertext for this public key and the secret inside it. The message is only for tests."""
    message = message or secrets.token_bytes(32)
    shared_secret, randomness = _g(message + hashlib.sha3_256(public_key).digest())
    return _encrypt(public_key, message, randomness), shared_secret


def decaps(ciphertext, secret_key):
    """Decrypt, encrypt again and compare. A changed ciphertext gives J(z || c), never an error."""
    if len(ciphertext) != CIPHERTEXT_BYTES:
        raise ValueError(f"a ciphertext has {CIPHERTEXT_BYTES} bytes")
    secret_part, public_key = secret_key[:1152], secret_key[1152:2336]
    key_hash, z = secret_key[2336:2368], secret_key[2368:]
    message = _decrypt(secret_part, ciphertext)
    shared_secret, randomness = _g(message + key_hash)
    if _encrypt(public_key, message, randomness) == ciphertext:
        return shared_secret
    return hashlib.shake_256(z + ciphertext).digest(32)
