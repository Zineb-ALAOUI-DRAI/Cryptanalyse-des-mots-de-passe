import csv
import os
import random
import string

from tqdm import tqdm

from hashing import (
    md5, sha1, ntlm, sha256_nosalt, sha256_salted, sha512,
    pbkdf2, scrypt, make_bcrypt, make_argon2,
)

rng = random.Random(42)

N_WEAK = N_MEDIUM = N_STRONG = 20
N_PASSPHRASE = 15
N_VARIANTE = 15

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "..", "data")

WEAK_POOL = [
    "123456", "password", "12345678", "qwerty", "azerty", "111111",
    "123123", "admin", "welcome", "letmein", "iloveyou", "abc123",
    "motdepasse", "000000", "casablanca", "marwa2024", "football",
    "monkey", "dragon", "soleil",
]

WORDS = [
    "casablanca", "maroc", "soleil", "football", "ordinateur", "securite",
    "cyber", "hacker", "atlas", "rabat", "marrakech", "tanger", "etudiant",
    "ingenieur", "emsi", "python", "linux", "reseau", "cloud", "docker",
]

PASSPHRASE_WORDS = [
    "cheval", "tasse", "orage", "lune", "pomme", "riviere", "montagne",
    "guitare", "soleil", "nuage", "foret", "tigre", "etoile", "bateau",
    "jardin", "fenetre", "horloge", "lampe", "chat", "livre", "pont",
    "neige", "sable", "vent", "miroir",
]

VARIANTE_BASES = [
    "password", "soleil", "maroc", "admin", "welcome", "dragon", "casablanca",
    "football", "secret", "bonjour", "liberte", "etudiant", "ordinateur",
    "securite", "motdepasse",
]

LEET_MAP = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"}


def weak_password(i):
    return WEAK_POOL[i % len(WEAK_POOL)]


def medium_password():
    word = rng.choice(WORDS).capitalize()
    digits = "".join(rng.choice(string.digits) for _ in range(rng.randint(2, 4)))
    return word + digits


def strong_password():
    alphabet = string.ascii_letters + string.digits + "!@#$%&*?"
    return "".join(rng.choice(alphabet) for _ in range(12))


def passphrase_password():
    words = rng.sample(PASSPHRASE_WORDS, 4)
    sep = rng.choice(["-", ".", "_", ""])
    return sep.join(words)


def variante_password():
    base = rng.choice(VARIANTE_BASES)
    chars = []
    for ch in base:
        low = ch.lower()
        if low in LEET_MAP and rng.random() < 0.8:
            chars.append(LEET_MAP[low])
        else:
            chars.append(ch)
    pwd = "".join(chars)
    if rng.random() < 0.6:
        pwd = pwd[0].upper() + pwd[1:]
    if rng.random() < 0.5:
        pwd += rng.choice(["", "1", "123", "2024", "2025", "!"])
    return pwd


def main():
    os.makedirs(DATA_DIR, exist_ok=True)

    users = []
    for i in range(N_WEAK):
        users.append(("faible", weak_password(i)))
    for _ in range(N_MEDIUM):
        users.append(("moyen", medium_password()))
    for _ in range(N_STRONG):
        users.append(("fort", strong_password()))
    seen = set()
    while sum(1 for p, _ in users if p == "passphrase") < N_PASSPHRASE:
        pwd = passphrase_password()
        if pwd not in seen:
            seen.add(pwd)
            users.append(("passphrase", pwd))
    while sum(1 for p, _ in users if p == "variante") < N_VARIANTE:
        pwd = variante_password()
        if pwd not in seen:
            seen.add(pwd)
            users.append(("variante", pwd))

    path = os.path.join(DATA_DIR, "dataset.csv")
    fieldnames = ["user", "profile", "password", "salt_hex",
                  "md5", "sha1", "ntlm", "sha256_nosalt", "sha256_salted",
                  "sha512", "pbkdf2", "scrypt", "bcrypt", "argon2"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for n, (profile, pwd) in enumerate(
                tqdm(users, desc="Hachage des comptes", unit="compte", ncols=100), start=1):
            salt = rng.randbytes(16)
            w.writerow({
                "user": f"user{n:03d}", "profile": profile, "password": pwd,
                "salt_hex": salt.hex(),
                "md5": md5(pwd), "sha1": sha1(pwd), "ntlm": ntlm(pwd),
                "sha256_nosalt": sha256_nosalt(pwd),
                "sha256_salted": sha256_salted(pwd, salt),
                "sha512": sha512(pwd),
                "pbkdf2": pbkdf2(pwd, salt),
                "scrypt": scrypt(pwd, salt),
                "bcrypt": make_bcrypt(pwd),
                "argon2": make_argon2(pwd),
            })

    wl = os.path.join(DATA_DIR, "wordlist.txt")
    with open(wl, "w", encoding="utf-8") as f:
        for word in sorted(set(WEAK_POOL + WORDS + VARIANTE_BASES + PASSPHRASE_WORDS)):
            f.write(word + "\n")

    print(f"\nBase creee       : {os.path.abspath(path)} ({len(users)} comptes)")
    print(f"Dictionnaire     : {os.path.abspath(wl)}")


if __name__ == "__main__":
    main()
