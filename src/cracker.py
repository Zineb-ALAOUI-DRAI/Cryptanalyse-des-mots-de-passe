import csv
import itertools
import os
import string
import time

from tqdm import tqdm

from hashing import (
    sha256_nosalt, sha256_salted, verify_bcrypt, verify_argon2,
    make_bcrypt, make_argon2,
)
from make_dataset import PASSPHRASE_WORDS

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "..", "data")
RESULTS_DIR = os.path.join(BASE_DIR, "..", "results")

SAMPLE_PER_PROFILE = 3
BRUTE_TIME_BUDGET_FAST = 4
BRUTE_TIME_BUDGET_SLOW = 8

PROFILE_ORDER = ["faible", "moyen", "fort", "passphrase", "variante"]

DIGITS = string.digits
ALNUM = string.ascii_lowercase + string.ascii_uppercase + string.digits
ALNUM_SYM = ALNUM + "!@#$%^&*()-_=+"

CHARSET_LABELS = {DIGITS: "chiffres", ALNUM: "alphanum", ALNUM_SYM: "alphanum+symboles"}

BRUTE_EXPERIMENTS = [
    (DIGITS, 4), (DIGITS, 5), (DIGITS, 6), (DIGITS, 7),
    (DIGITS, 8), (DIGITS, 9), (DIGITS, 10),
    (ALNUM, 7), (ALNUM, 9), (ALNUM, 10),
    (ALNUM_SYM, 7), (ALNUM_SYM, 9), (ALNUM_SYM, 10),
]

LEET_MAP = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"}
YEARS = [str(y) for y in range(1990, 2027)]


def load_dataset():
    with open(os.path.join(DATA_DIR, "dataset.csv"), newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_wordlist():
    with open(os.path.join(DATA_DIR, "wordlist.txt"), encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


def build_candidates_dictionary(base_words):
    suffixes = ["", "1", "12", "123", "2024", "2025", "2026", "!", "123!"]
    cands = set()
    for w in base_words:
        for form in (w, w.capitalize(), w.upper()):
            for suf in suffixes:
                cands.add(form + suf)
    return sorted(cands)


def leet(word):
    return "".join(LEET_MAP.get(ch.lower(), ch) for ch in word)


def build_candidates_rules(base_words):
    suffixes = [""] + YEARS + ["!", "123", "1", "2024", "2025"]
    cands = set()
    for w in base_words:
        bases = {w, w.capitalize(), w.upper(), leet(w), leet(w).capitalize(),
                 leet(w.capitalize())}
        for form in bases:
            for suf in suffixes:
                cands.add(form + suf)
    return sorted(cands)


def build_candidates_kdf(base_words):
    suffixes = ["", "1", "123", "2024", "2025", "!"]
    cands = set()
    for w in base_words:
        for form in (w, w.capitalize()):
            for suf in suffixes:
                cands.add(form + suf)
    return sorted(cands)


def build_candidates_hybrid(base_words):
    cands = set()
    masks = [f"{i:02d}" for i in range(100)]
    for w in base_words:
        for form in (w, w.capitalize()):
            for m in masks:
                cands.add(form + m)
    return sorted(cands)


def build_candidates_combo(words=PASSPHRASE_WORDS):
    seps = ["-", ".", "_", ""]
    cands = set()
    for combo in itertools.permutations(words, 4):
        for sep in seps:
            cands.add(sep.join(combo))
    return sorted(cands)


def try_candidates(candidates, matches_fn):
    start = time.perf_counter()
    for i, cand in enumerate(candidates, start=1):
        if matches_fn(cand):
            return True, cand, i, time.perf_counter() - start
    return False, None, len(candidates), time.perf_counter() - start


def make_row(user, profile, algo, found, pwd, attempts, elapsed):
    rate = attempts / elapsed if elapsed > 0 else float("inf")
    return {
        "user": user, "profile": profile, "hash_type": algo,
        "cracked": found, "password_found": pwd or "",
        "attempts": attempts, "time_s": round(elapsed, 6),
        "attempts_per_sec": round(rate, 1),
    }


def dictionary_attack(dataset, candidates, kdf_candidates):
    rows = []
    by_profile = {}
    for row in dataset:
        by_profile.setdefault(row["profile"], []).append(row)
    sample_users = set()
    for users in by_profile.values():
        for u in users[:SAMPLE_PER_PROFILE]:
            sample_users.add(u["user"])

    cracked_sha = 0
    total_attempts = total_time = 0.0
    bar = tqdm(dataset, desc="Dictionnaire (SHA sur 90 comptes)", unit="compte", ncols=100)
    for row in bar:
        user, profile = row["user"], row["profile"]
        salt = bytes.fromhex(row["salt_hex"])
        found, pwd, att, el = try_candidates(
            candidates, lambda c: sha256_nosalt(c) == row["sha256_nosalt"])
        rows.append(make_row(user, profile, "sha256_nosalt", found, pwd, att, el))
        cracked_sha += 1 if found else 0
        total_attempts += att; total_time += el
        found, pwd, att, el = try_candidates(
            candidates, lambda c, s=salt, h=row["sha256_salted"]: sha256_salted(c, s) == h)
        rows.append(make_row(user, profile, "sha256_salted", found, pwd, att, el))
        total_attempts += att; total_time += el
        rate = total_attempts / total_time if total_time > 0 else 0
        bar.set_postfix(casses=f"{cracked_sha}", essais_s=f"{rate:,.0f}")
        if user in sample_users:
            for algo, vfn in [("bcrypt", verify_bcrypt), ("argon2", verify_argon2)]:
                target = row[algo]
                found, pwd, att, el = try_candidates(
                    kdf_candidates, lambda c, h=target, v=vfn: v(c, h))
                rows.append(make_row(user, profile, algo, found, pwd, att, el))
    bar.close()
    return rows


def precompute_table(candidates):
    return {sha256_nosalt(c): c for c in candidates}


def run_attack(name, candidates, dataset):
    t0 = time.perf_counter()
    table = precompute_table(candidates)
    rows = []
    for profile in PROFILE_ORDER:
        accounts = [r for r in dataset if r["profile"] == profile]
        cracked = sum(1 for r in accounts if r["sha256_nosalt"] in table)
        rows.append({
            "attack": name, "profile": profile,
            "comptes": len(accounts), "casses": cracked,
            "taux_percent": round(100 * cracked / len(accounts), 1) if accounts else 0,
            "n_candidats": len(candidates),
            "temps_s": round(time.perf_counter() - t0, 4),
        })
    return rows


def run_compared_attacks(dataset, words):
    attacks = [
        ("Dictionnaire", build_candidates_dictionary(words)),
        ("Regles (type Hashcat)", build_candidates_rules(words)),
        ("Hybride (mot + 2 chiffres)", build_candidates_hybrid(words)),
        ("Combinaison (4 mots)", build_candidates_combo()),
    ]
    rows = []
    for name, cands in attacks:
        print(f"  {name:<30} : {len(cands):>7,} candidats")
        rows.extend(run_attack(name, cands, dataset))
    return rows


def last_combo(charset, length):
    return charset[-1] * length


def brute_force(charset, length, hash_type, matches_fn, time_budget,
                check_interval=16384, desc=""):
    space_size = len(charset) ** length
    start = time.perf_counter()
    attempts = 0
    found, pwd = False, None
    bar = tqdm(total=space_size, desc=desc or hash_type, unit="essai", ncols=100, leave=False)
    last = 0
    for combo in itertools.product(charset, repeat=length):
        attempts += 1
        cand = "".join(combo)
        if matches_fn(cand):
            found, pwd = True, cand
            break
        if attempts % check_interval == 0:
            el = time.perf_counter() - start
            rate = attempts / el if el > 0 else 0
            bar.update(attempts - last); last = attempts
            bar.set_postfix(essais_s=f"{rate:,.0f}", couv=f"{100*attempts/space_size:.4f}%")
            if el > time_budget:
                break
    bar.update(attempts - last); bar.close()
    elapsed = time.perf_counter() - start
    rate = attempts / elapsed if elapsed > 0 else float("inf")
    coverage = 100 * attempts / space_size
    est_full = space_size / rate if rate > 0 else float("inf")
    return {
        "hash_type": hash_type, "charset": CHARSET_LABELS[charset], "length": length,
        "space_size": space_size, "cracked": found, "password_found": pwd or "",
        "attempts": attempts, "time_s": round(elapsed, 4),
        "attempts_per_sec": round(rate, 1),
        "coverage_percent": round(coverage, 6),
        "est_full_crack_s": round(est_full, 4),
    }


def run_bruteforce():
    rows = []

    def report(r):
        etat = "CASSE" if r["cracked"] else "non casse"
        tqdm.write(f"  -> {r['hash_type']:<13} {r['charset']:<18} long.{r['length']:>2} : "
                   f"{etat}, {r['attempts_per_sec']:,.0f} essais/s, "
                   f"couverture {r['coverage_percent']:.4f} %")

    for charset, length in BRUTE_EXPERIMENTS:
        target = last_combo(charset, length)
        h = sha256_nosalt(target)
        desc = f"BF SHA {CHARSET_LABELS[charset]} long.{length}"
        tqdm.write(f"Brute force SHA-256 {CHARSET_LABELS[charset]} longueur {length} "
                   f"(espace={len(charset)**length:,})...")
        r = brute_force(charset, length, "sha256_nosalt",
                        lambda c, h=h: sha256_nosalt(c) == h,
                        time_budget=BRUTE_TIME_BUDGET_FAST, desc=desc)
        rows.append(r); report(r)

    target4 = "9999"
    h_bcrypt = make_bcrypt(target4)
    h_argon2 = make_argon2(target4)
    for algo, vfn, h in [("bcrypt", verify_bcrypt, h_bcrypt),
                         ("argon2", verify_argon2, h_argon2)]:
        desc = f"BF {algo} 4 chiffres (budget {BRUTE_TIME_BUDGET_SLOW}s)"
        tqdm.write(f"Brute force {algo} 4 chiffres (borne a {BRUTE_TIME_BUDGET_SLOW}s)...")
        r = brute_force(DIGITS, 4, algo, lambda c, v=vfn, hh=h: v(c, hh),
                        time_budget=BRUTE_TIME_BUDGET_SLOW, check_interval=1, desc=desc)
        rows.append(r); report(r)
    return rows


def write_csv(path, rows, fieldnames):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    dataset = load_dataset()
    words = load_wordlist()
    base_candidates = build_candidates_dictionary(words)
    print(f"{len(base_candidates)} candidats de base (dictionnaire).\n")

    print("=== Attaque par dictionnaire (baseline, 4 algos) ===")
    kdf_candidates = build_candidates_kdf(words)
    dict_rows = dictionary_attack(dataset, base_candidates, kdf_candidates)
    write_csv(os.path.join(RESULTS_DIR, "dictionary_results.csv"), dict_rows,
              ["user", "profile", "hash_type", "cracked", "password_found",
               "attempts", "time_s", "attempts_per_sec"])

    print("\n=== Attaques comparees (dictionnaire / regles / hybride) ===")
    attack_rows = run_compared_attacks(dataset, words)
    write_csv(os.path.join(RESULTS_DIR, "attacks_results.csv"), attack_rows,
              ["attack", "profile", "comptes", "casses", "taux_percent",
               "n_candidats", "temps_s"])

    print("\n=== Recherche exhaustive (brute force, longueurs 4-10) ===")
    brute_rows = run_bruteforce()
    write_csv(os.path.join(RESULTS_DIR, "bruteforce_results.csv"), brute_rows,
              ["hash_type", "charset", "length", "space_size", "cracked",
               "password_found", "attempts", "time_s", "attempts_per_sec",
               "coverage_percent", "est_full_crack_s"])

    print("\nResultats ecrits dans :")
    for name in ("dictionary_results.csv", "attacks_results.csv", "bruteforce_results.csv"):
        print(" -", os.path.join(RESULTS_DIR, name))


if __name__ == "__main__":
    main()
