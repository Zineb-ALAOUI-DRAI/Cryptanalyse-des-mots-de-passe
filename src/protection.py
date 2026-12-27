import csv
import hashlib
import hmac
import os
import secrets

from zxcvbn import zxcvbn

from hashing import sha256_salted

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "..", "data")
RESULTS_DIR = os.path.join(BASE_DIR, "..", "results")

PEPPER = secrets.token_bytes(32)

RATE_LIMITS = [
    ("Hors ligne (SHA-256)", 1_000_000.0),
    ("En ligne sans limite (~100/s)", 100.0),
    ("Rate-limit 5 essais / 15 min", 5 / (15 * 60)),
    ("Rate-limit 3 essais / h + blocage", 3 / 3600),
]


def load_dataset():
    with open(os.path.join(DATA_DIR, "dataset.csv"), newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_candidates():
    with open(os.path.join(DATA_DIR, "wordlist.txt"), encoding="utf-8") as f:
        base = [line.strip() for line in f if line.strip()]
    suffixes = ["", "1", "12", "123", "2024", "2025", "2026", "!", "123!"]
    cands = set()
    for w in base:
        for form in (w, w.capitalize(), w.upper()):
            for suf in suffixes:
                cands.add(form + suf)
    return sorted(cands)


def read_throughput():
    hps = {"SHA-256": 1_000_000.0, "Argon2id": 130.0}
    path = os.path.join(RESULTS_DIR, "benchmark_results.csv")
    if os.path.exists(path):
        for r in csv.DictReader(open(path, encoding="utf-8")):
            hps[r["algorithm"]] = float(r["hashes_per_second"])
    return hps


def sha256_peppered(pwd, salt, pepper):
    msg = salt + pwd.encode("utf-8")
    return hashlib.sha256(hmac.new(pepper, msg, hashlib.sha256).digest()).hexdigest()


def analyse_pepper(dataset, candidates):
    rows = []
    for row in dataset:
        row["_salt"] = bytes.fromhex(row["salt_hex"])
        row["_peppered"] = sha256_peppered(row["password"], row["_salt"], PEPPER)

    weak = [r for r in dataset if r["profile"] == "faible"]

    cracked_salt = 0
    for row in weak:
        for c in candidates:
            if sha256_salted(c, row["_salt"]) == row["sha256_salted"]:
                cracked_salt += 1
                break
    rows.append({
        "scenario": "A. Sel seul (attaquant recalcule par sel)",
        "poivre_connu": "sans objet",
        "comptes_faibles": len(weak), "casses": cracked_salt,
        "commentaire": "Les mots de passe faibles tombent : le sel ne cache pas le candidat.",
    })

    cracked_nopepper = 0
    for row in weak:
        for c in candidates:
            if sha256_salted(c, row["_salt"]) == row["_peppered"]:
                cracked_nopepper += 1
                break
    rows.append({
        "scenario": "B. Sel + poivre, POIVRE INCONNU (fuite base seule)",
        "poivre_connu": "non",
        "comptes_faibles": len(weak), "casses": cracked_nopepper,
        "commentaire": "0 casse : sans la cle secrete, les candidats ne correspondent jamais.",
    })

    cracked_pepper = 0
    for row in weak:
        for c in candidates:
            if sha256_peppered(c, row["_salt"], PEPPER) == row["_peppered"]:
                cracked_pepper += 1
                break
    rows.append({
        "scenario": "C. Sel + poivre, POIVRE CONNU (fuite cle incluse)",
        "poivre_connu": "oui",
        "comptes_faibles": len(weak), "casses": cracked_pepper,
        "commentaire": "Protection annulee : le poivre est une defense en profondeur, pas un substitut.",
    })

    path = os.path.join(RESULTS_DIR, "pepper_analysis.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["scenario", "poivre_connu",
                                          "comptes_faibles", "casses", "commentaire"])
        w.writeheader(); w.writerows(rows)
    print("Sel vs poivre :")
    for r in rows:
        print(f"  {r['scenario']:<48} -> {r['casses']}/{r['comptes_faibles']} casses")
    return path


def analyse_rate_limit(candidates):
    n = len(candidates)
    rows = []
    for name, rate in RATE_LIMITS:
        seconds = n / rate
        rows.append({
            "scenario": name,
            "essais_par_seconde": rate,
            "candidats": n,
            "temps_total_s": round(seconds, 2),
            "temps_lisible": human(seconds),
        })
    path = os.path.join(RESULTS_DIR, "rate_limit_analysis.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["scenario", "essais_par_seconde",
                                          "candidats", "temps_total_s", "temps_lisible"])
        w.writeheader(); w.writerows(rows)
    print("\nRate-limiting (parcourir %d candidats) :" % n)
    for r in rows:
        print(f"  {r['scenario']:<38} -> {r['temps_lisible']}")
    return path


def human(s):
    s = float(s)
    if s < 1: return f"{s*1000:.1f} ms"
    if s < 60: return f"{s:.1f} s"
    if s < 3600: return f"{s/60:.1f} min"
    if s < 86400: return f"{s/3600:.1f} h"
    if s < 31557600: return f"{s/86400:.1f} jours"
    y = s / 31557600
    return f"{y:.1f} ans" if y < 1000 else f"{y/100:.0f} siecles"


def analyse_zxcvbn(dataset, hps):
    sha = hps.get("SHA-256", 1_000_000.0)
    argon = hps.get("Argon2id", 130.0)

    cracked = set()
    dpath = os.path.join(RESULTS_DIR, "dictionary_results.csv")
    if os.path.exists(dpath):
        for r in csv.DictReader(open(dpath, encoding="utf-8")):
            if r["hash_type"] == "sha256_nosalt" and r["cracked"] == "True":
                cracked.add(r["user"])

    rows = []
    for row in dataset:
        res = zxcvbn(row["password"])
        guesses = float(res["guesses"])
        rows.append({
            "user": row["user"], "profile": row["profile"],
            "longueur": len(row["password"]),
            "zxcvbn_score": res["score"],
            "guesses_log10": round(res["guesses_log10"], 2),
            "temps_sha256": human(guesses / sha),
            "temps_argon2id": human(guesses / argon),
            "casse_reellement": row["user"] in cracked,
        })
    path = os.path.join(RESULTS_DIR, "zxcvbn_scores.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["user", "profile", "longueur",
                                          "zxcvbn_score", "guesses_log10",
                                          "temps_sha256", "temps_argon2id",
                                          "casse_reellement"])
        w.writeheader(); w.writerows(rows)

    print("\nScore zxcvbn moyen par profil :")
    agg = {}
    for r in rows:
        agg.setdefault(r["profile"], []).append(r["zxcvbn_score"])
    for p in ["faible", "moyen", "fort", "passphrase", "variante"]:
        if p in agg:
            vals = agg[p]
            print(f"  {p:<11} score moyen {sum(vals)/len(vals):.1f} (n={len(vals)})")
    return path


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    dataset = load_dataset()
    candidates = load_candidates()
    hps = read_throughput()
    print(f"{len(candidates)} candidats, {len(dataset)} comptes.\n")
    p1 = analyse_pepper(dataset, candidates)
    p2 = analyse_rate_limit(candidates)
    p3 = analyse_zxcvbn(dataset, hps)
    print("\nResultats :")
    for p in (p1, p2, p3):
        print(" -", p)


if __name__ == "__main__":
    main()
