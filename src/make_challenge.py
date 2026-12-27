import csv
import os
import random

from hashing import sha256_nosalt, sha256_salted, make_bcrypt, make_argon2

rng = random.Random(1337)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "..", "data")

CHALLENGE = [
    ("commun", "123456", "sha256_nosalt"),
    ("commun", "password", "sha256_nosalt"),
    ("commun", "qwerty", "sha256_salted"),
    ("commun", "iloveyou", "sha256_salted"),
    ("commun", "dragon", "bcrypt"),
    ("pin", "4280", "sha256_nosalt"),
    ("pin", "007007", "sha256_nosalt"),
    ("pin", "95123", "sha256_salted"),
    ("moyen", "Soleil2026", "sha256_nosalt"),
    ("moyen", "Cyber123", "sha256_salted"),
    ("moyen", "Maroc2024", "bcrypt"),
    ("fort", "G7!xQ2@mZ9p", "sha256_salted"),
    ("fort", "v#8KpL!4wR2t", "bcrypt"),
    ("fort", "N3@kT7$zR9wX", "argon2"),
    ("fort", "Hd2!rW6%kD8sB", "argon2"),
]


def make_hash(hash_type, pwd):
    if hash_type == "sha256_nosalt":
        return sha256_nosalt(pwd), ""
    if hash_type == "sha256_salted":
        salt = rng.randbytes(16)
        return sha256_salted(pwd, salt), salt.hex()
    if hash_type == "bcrypt":
        return make_bcrypt(pwd), ""
    if hash_type == "argon2":
        return make_argon2(pwd), ""
    raise ValueError(hash_type)


def main():
    os.makedirs(DATA_DIR, exist_ok=True)

    hashes_rows, solution_rows = [], []
    for i, (category, pwd, hash_type) in enumerate(CHALLENGE, start=1):
        cid = f"chal{i:02d}"
        h, salt_hex = make_hash(hash_type, pwd)
        hashes_rows.append({
            "challenge_id": cid, "hash_type": hash_type,
            "hash": h, "salt_hex": salt_hex,
        })
        solution_rows.append({
            "challenge_id": cid, "password": pwd,
            "category": category, "hash_type": hash_type,
        })
        print(f"[{cid}] {hash_type:<14} ({category})")

    hpath = os.path.join(DATA_DIR, "challenge_hashes.csv")
    with open(hpath, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["challenge_id", "hash_type", "hash", "salt_hex"])
        w.writeheader()
        w.writerows(hashes_rows)

    spath = os.path.join(DATA_DIR, "challenge_solution.csv")
    with open(spath, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["challenge_id", "password", "category", "hash_type"])
        w.writeheader()
        w.writerows(solution_rows)

    print(f"\nEmpreintes du challenge (attaquant) : {hpath} ({len(hashes_rows)} entrees)")
    print(f"Solution (verite terrain, a part)   : {spath}")
    print("NB : jeu de SUBSTITUTION simulant des empreintes inedites de l'enseignant.")


if __name__ == "__main__":
    main()
