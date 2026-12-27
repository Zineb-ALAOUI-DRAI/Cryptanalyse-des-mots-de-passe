import hashlib
import hmac
import struct

import bcrypt
from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHash

BCRYPT_ROUNDS = 8
ARGON2_TIME_COST = 2
ARGON2_MEMORY_COST = 8192
ARGON2_PARALLELISM = 1

SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32

PBKDF2_ITERATIONS = 200_000
PBKDF2_DKLEN = 32

PH = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
    type=Type.ID,
)

ALGORITHMS = ["sha256_nosalt", "sha256_salted", "bcrypt", "argon2"]

ALGO_LABELS = {
    "md5": "MD5 (herite)",
    "sha1": "SHA-1 (herite)",
    "ntlm": "NTLM (Windows)",
    "sha256_nosalt": "SHA-256 (sans sel)",
    "sha256_salted": "SHA-256 (avec sel)",
    "sha512": "SHA-512",
    "pbkdf2": "PBKDF2-HMAC-SHA256",
    "scrypt": "scrypt",
    "bcrypt": "bcrypt",
    "argon2": "Argon2id",
}

FAST_ALGOS = ["md5", "sha1", "ntlm", "sha256_nosalt", "sha256_salted", "sha512"]
KDF_ALGOS = ["pbkdf2", "scrypt", "bcrypt", "argon2"]


def _md4(data: bytes) -> bytes:
    def lrot(x, n):
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    orig_len_bits = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", orig_len_bits)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d

        def f(x, y, z): return (x & y) | (~x & z)
        def g(x, y, z): return (x & y) | (x & z) | (y & z)
        def h(x, y, z): return x ^ y ^ z

        for i in range(0, 16, 4):
            a = lrot(a + f(b, c, d) + x[i], 3)
            d = lrot(d + f(a, b, c) + x[i + 1], 7)
            c = lrot(c + f(d, a, b) + x[i + 2], 11)
            b = lrot(b + f(c, d, a) + x[i + 3], 19)
        for i in range(4):
            a = lrot(a + g(b, c, d) + x[i] + 0x5A827999, 3)
            d = lrot(d + g(a, b, c) + x[i + 4] + 0x5A827999, 5)
            c = lrot(c + g(d, a, b) + x[i + 8] + 0x5A827999, 9)
            b = lrot(b + g(c, d, a) + x[i + 12] + 0x5A827999, 13)
        for i in [0, 2, 1, 3]:
            a = lrot(a + h(b, c, d) + x[i] + 0x6ED9EBA1, 3)
            d = lrot(d + h(a, b, c) + x[i + 8] + 0x6ED9EBA1, 9)
            c = lrot(c + h(d, a, b) + x[i + 4] + 0x6ED9EBA1, 11)
            b = lrot(b + h(c, d, a) + x[i + 12] + 0x6ED9EBA1, 15)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


def md5(pwd: str) -> str:
    return hashlib.md5(pwd.encode("utf-8")).hexdigest()


def sha1(pwd: str) -> str:
    return hashlib.sha1(pwd.encode("utf-8")).hexdigest()


def ntlm(pwd: str) -> str:
    return _md4(pwd.encode("utf-16-le")).hex()


def sha256_nosalt(pwd: str) -> str:
    return hashlib.sha256(pwd.encode("utf-8")).hexdigest()


def sha256_salted(pwd: str, salt: bytes) -> str:
    return hashlib.sha256(salt + pwd.encode("utf-8")).hexdigest()


def sha512(pwd: str) -> str:
    return hashlib.sha512(pwd.encode("utf-8")).hexdigest()


def pbkdf2(pwd: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", pwd.encode("utf-8"), salt, iterations, dklen=PBKDF2_DKLEN
    ).hex()


def scrypt(pwd: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R,
           p: int = SCRYPT_P) -> str:
    return hashlib.scrypt(
        pwd.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=SCRYPT_DKLEN,
        maxmem=0,
    ).hex()


def make_bcrypt(pwd: str, rounds: int = BCRYPT_ROUNDS) -> str:
    return bcrypt.hashpw(
        pwd.encode("utf-8"), bcrypt.gensalt(rounds=rounds)
    ).decode("utf-8")


def make_argon2(pwd: str) -> str:
    return PH.hash(pwd)


def make_argon2_custom(pwd: str, time_cost: int, memory_cost: int,
                       parallelism: int = ARGON2_PARALLELISM) -> str:
    ph = PasswordHasher(time_cost=time_cost, memory_cost=memory_cost,
                        parallelism=parallelism, type=Type.ID)
    return ph.hash(pwd)


def verify_md5(candidate: str, target_hash: str) -> bool:
    return md5(candidate) == target_hash


def verify_sha1(candidate: str, target_hash: str) -> bool:
    return sha1(candidate) == target_hash


def verify_ntlm(candidate: str, target_hash: str) -> bool:
    return ntlm(candidate) == target_hash


def verify_sha256_nosalt(candidate: str, target_hash: str) -> bool:
    return sha256_nosalt(candidate) == target_hash


def verify_sha256_salted(candidate: str, salt: bytes, target_hash: str) -> bool:
    return sha256_salted(candidate, salt) == target_hash


def verify_sha512(candidate: str, target_hash: str) -> bool:
    return sha512(candidate) == target_hash


def verify_pbkdf2(candidate: str, salt: bytes, target_hash: str,
                  iterations: int = PBKDF2_ITERATIONS) -> bool:
    return hmac.compare_digest(pbkdf2(candidate, salt, iterations), target_hash)


def verify_scrypt(candidate: str, salt: bytes, target_hash: str) -> bool:
    return hmac.compare_digest(scrypt(candidate, salt), target_hash)


def verify_bcrypt(candidate: str, target_hash: str) -> bool:
    try:
        return bcrypt.checkpw(candidate.encode("utf-8"), target_hash.encode("utf-8"))
    except ValueError:
        return False


def verify_argon2(candidate: str, target_hash: str) -> bool:
    try:
        return PH.verify(target_hash, candidate)
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False
