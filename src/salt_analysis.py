import csv
import os
import time

from tqdm import tqdm

from hashing import sha256_nosalt, sha256_salted

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "..", "data")
RESULTS_DIR = os.path.join(BASE_DIR, "..", "results")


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


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    dataset = load_dataset()
    candidates = load_candidates()
    n_cand = len(candidates)
    distinct_salts = {row["salt_hex"] for row in dataset}
    n_salts = len(distinct_salts)

    rows = []

    t0 = time.perf_counter()
    table = {sha256_nosalt(c): c for c in candidates}
    t_build = time.perf_counter() - t0
    rows.append({
        "scenario": "1. Construction table arc-en-ciel (precalculee, sans sel)",
        "cible": "SHA-256 sans sel",
        "comptes_testes": 0, "comptes_casses": 0,
        "hachages_calcules": n_cand, "recherches_table": 0,
        "temps_s": round(t_build, 6),
        "commentaire": f"{n_cand} empreintes precalculees, payees UNE fois.",
    })

    t0 = time.perf_counter()
    cracked_nosalt = sum(1 for row in dataset if row["sha256_nosalt"] in table)
    t2 = time.perf_counter() - t0
    rows.append({
        "scenario": "2. SANS sel via table (reutilisation)",
        "cible": "SHA-256 sans sel",
        "comptes_testes": len(dataset), "comptes_casses": cracked_nosalt,
        "hachages_calcules": 0, "recherches_table": len(dataset),
        "temps_s": round(t2, 6),
        "commentaire": "0 hachage additionnel : la meme table sert pour tous les comptes.",
    })

    t0 = time.perf_counter()
    cracked_salted_table = sum(1 for row in dataset if row["sha256_salted"] in table)
    t3 = time.perf_counter() - t0
    rows.append({
        "scenario": "3. AVEC sel via la MEME table",
        "cible": "SHA-256 avec sel",
        "comptes_testes": len(dataset), "comptes_casses": cracked_salted_table,
        "hachages_calcules": 0, "recherches_table": len(dataset),
        "temps_s": round(t3, 6),
        "commentaire": "0 correspondance : la table precalculee est INUTILE sur du sale.",
    })

    t0 = time.perf_counter()
    hashes_done = 0
    cracked_salted = 0
    bar = tqdm(dataset, desc="Sc.4 recalcul par sel", unit="compte", ncols=100)
    for row in bar:
        salt = bytes.fromhex(row["salt_hex"])
        target = row["sha256_salted"]
        for c in candidates:
            hashes_done += 1
            if sha256_salted(c, salt) == target:
                cracked_salted += 1
                break
        bar.set_postfix(casses=f"{cracked_salted}", hachages=f"{hashes_done:,}")
    bar.close()
    t4 = time.perf_counter() - t0
    rows.append({
        "scenario": "4. AVEC sel (recalcul par sel)",
        "cible": "SHA-256 avec sel",
        "comptes_testes": len(dataset), "comptes_casses": cracked_salted,
        "hachages_calcules": hashes_done, "recherches_table": 0,
        "temps_s": round(t4, 6),
        "commentaire": f"Travail refait pour chacun des {n_salts} sels distincts : "
                       f"aucune reutilisation.",
    })

    path = os.path.join(RESULTS_DIR, "salt_analysis.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print("=== IMPACT DU SEL : synthese ===")
    print(f"Candidats du dictionnaire      : {n_cand}")
    print(f"Sels distincts (90 comptes)    : {n_salts}")
    print(f"Sc.2 SANS sel  : {cracked_nosalt}/{len(dataset)} casses, 0 hachage (table reutilisee)")
    print(f"Sc.3 table sur sale : {cracked_salted_table}/{len(dataset)} casses (table inutile)")
    print(f"Sc.4 AVEC sel  : {cracked_salted}/{len(dataset)} casses, "
          f"{hashes_done:,} hachages (~x{n_salts} vs sans sel)")
    print(f"\nConclusion : le sel ne protege PAS un mot de passe faible pris "
          f"individuellement,\nmais il multiplie le cout d'attaque par le nombre "
          f"de sels distincts\net annule tout l'interet des tables precalculees.")
    print(f"\nResultats enregistres dans : {path}")


if __name__ == "__main__":
    main()
