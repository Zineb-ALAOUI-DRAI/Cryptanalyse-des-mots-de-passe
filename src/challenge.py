import csv
import itertools
import os
import string
import time

from tqdm import tqdm

from hashing import (
    sha256_nosalt, sha256_salted, verify_bcrypt, verify_argon2,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "..", "data")
RESULTS_DIR = os.path.join(BASE_DIR, "..", "results")

PIN_MAX_LENGTH = 6
BRUTE_TIME_BUDGET = 8


def load_challenge():
    with open(os.path.join(DATA_DIR, "challenge_hashes.csv"), newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_solution():
    path = os.path.join(DATA_DIR, "challenge_solution.csv")
    if not os.path.exists(path):
        return {}
    with open(path, newline="", encoding="utf-8") as f:
        return {r["challenge_id"]: r["password"] for r in csv.DictReader(f)}


def load_candidates():
    with open(os.path.join(DATA_DIR, "wordlist.txt"), encoding="utf-8") as f:
        base = [line.strip() for line in f if line.strip()]
    extra = ["iloveyou", "dragon", "soleil", "cyber", "maroc", "qwerty", "password"]
    suffixes = ["", "1", "12", "123", "2023", "2024", "2025", "2026", "!"]
    cands = set()
    for w in set(base + extra):
        for form in (w, w.capitalize(), w.upper()):
            for suf in suffixes:
                cands.add(form + suf)
    return sorted(cands)


def match_fn_for(entry):
    ht = entry["hash_type"]
    h = entry["hash"]
    if ht == "sha256_nosalt":
        return lambda c: sha256_nosalt(c) == h
    if ht == "sha256_salted":
        salt = bytes.fromhex(entry["salt_hex"])
        return lambda c: sha256_salted(c, salt) == h
    if ht == "bcrypt":
        return lambda c: verify_bcrypt(c, h)
    if ht == "argon2":
        return lambda c: verify_argon2(c, h)
    raise ValueError(ht)


def dictionary_phase(match, candidates):
    start = time.perf_counter()
    for i, c in enumerate(candidates, start=1):
        if match(c):
            return True, c, i, time.perf_counter() - start
    return False, None, len(candidates), time.perf_counter() - start


def pin_bruteforce_phase(match):
    start = time.perf_counter()
    attempts = 0
    for length in range(3, PIN_MAX_LENGTH + 1):
        for combo in itertools.product(string.digits, repeat=length):
            attempts += 1
            cand = "".join(combo)
            if match(cand):
                return True, cand, attempts, time.perf_counter() - start
            if (attempts & 0x3FFF) == 0 and (time.perf_counter() - start) > BRUTE_TIME_BUDGET:
                return False, None, attempts, time.perf_counter() - start
    return False, None, attempts, time.perf_counter() - start


def attack(entry, candidates):
    match = match_fn_for(entry)

    found, pwd, att, el = dictionary_phase(match, candidates)
    if found:
        rate = att / el if el > 0 else float("inf")
        return True, pwd, "dictionnaire", att, el, rate

    if entry["hash_type"].startswith("sha256"):
        found2, pwd2, att2, el2 = pin_bruteforce_phase(match)
        total_att = att + att2
        total_el = el + el2
        rate = total_att / total_el if total_el > 0 else float("inf")
        if found2:
            return True, pwd2, "brute force (chiffres)", total_att, total_el, rate
        return False, None, "dictionnaire + brute force", total_att, total_el, rate

    rate = att / el if el > 0 else float("inf")
    return False, None, "dictionnaire", att, el, rate


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    entries = load_challenge()
    candidates = load_candidates()
    solution = load_solution()
    print(f"{len(entries)} empreintes de challenge, {len(candidates)} candidats.\n")

    rows = []
    n_cracked_live = 0
    bar = tqdm(entries, desc="Challenge final", unit="empreinte", ncols=100)
    for entry in bar:
        cid = entry["challenge_id"]
        cracked, pwd, method, att, el, rate = attack(entry, candidates)
        correct = ""
        if solution:
            truth = solution.get(cid)
            correct = bool(cracked and pwd == truth)
        status = "CASSE" if cracked else "resiste"
        n_cracked_live += 1 if cracked else 0
        bar.set_postfix(casses=f"{n_cracked_live}/{len(entries)}")
        tqdm.write(f"[{cid}] {entry['hash_type']:<14} {status:<8} "
                   f"{'-> ' + pwd if pwd else ''} ({method})")
        rows.append({
            "challenge_id": cid, "hash_type": entry["hash_type"],
            "cracked": cracked, "password_found": pwd or "",
            "method": method, "attempts": att, "time_s": round(el, 6),
            "attempts_per_sec": round(rate, 1), "correct": correct,
        })

    path = os.path.join(RESULTS_DIR, "challenge_results.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    n_cracked = sum(1 for r in rows if r["cracked"])
    print(f"\n=== RESULTAT DU CHALLENGE ===")
    print(f"Empreintes cassees : {n_cracked}/{len(rows)} "
          f"({100*n_cracked/len(rows):.1f}%)")
    if solution:
        n_correct = sum(1 for r in rows if r["correct"] is True)
        print(f"Verification       : {n_correct}/{len(rows)} mots de passe exacts.")
    print(f"Resultats enregistres dans : {path}")


if __name__ == "__main__":
    main()
