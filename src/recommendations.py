import csv
import json
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(BASE_DIR, "..", "results")


def read_rows(name):
    path = os.path.join(RESULTS_DIR, name)
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def fmt_duration(seconds):
    s = float(seconds)
    if s < 1:
        return f"{s*1000:.1f} ms"
    if s < 60:
        return f"{s:.1f} s"
    if s < 3600:
        return f"{s/60:.1f} min"
    if s < 86400:
        return f"{s/3600:.1f} h"
    if s < 31557600:
        return f"{s/86400:.1f} jours"
    years = s / 31557600
    if years < 1000:
        return f"{years:.1f} ans"
    return f"{years/100:.0f} siecles"


def main():
    benchmark = read_rows("benchmark_results.csv")
    dictionary = read_rows("dictionary_results.csv")
    bruteforce = read_rows("bruteforce_results.csv")
    salt = read_rows("salt_analysis.csv")
    challenge = read_rows("challenge_results.csv")

    facts = {}

    hps = {r["algorithm"]: float(r["hashes_per_second"]) for r in benchmark}
    sha = hps.get("SHA-256")
    bcr = hps.get("bcrypt")
    arg = hps.get("Argon2id")
    if sha and bcr:
        facts["bcrypt_slowdown"] = round(sha / bcr)
    if sha and arg:
        facts["argon2_slowdown"] = round(sha / arg)
    facts["sha_hps"] = sha

    prof = {}
    for r in dictionary:
        if r["hash_type"] != "sha256_nosalt":
            continue
        p = r["profile"]
        prof.setdefault(p, [0, 0])
        prof[p][1] += 1
        if r["cracked"] in ("True", "true", True):
            prof[p][0] += 1
    facts["recovery_by_profile"] = {
        p: round(100 * c / t, 1) for p, (c, t) in prof.items()
    }

    bf = {}
    for r in bruteforce:
        if r["hash_type"] != "sha256_nosalt":
            continue
        key = f"{r['charset']}-{r['length']}"
        bf[key] = {
            "space_size": int(r["space_size"]),
            "est_full_crack_s": float(r["est_full_crack_s"]),
            "est_readable": fmt_duration(float(r["est_full_crack_s"])),
        }
    facts["bruteforce_estimates"] = bf

    for r in salt:
        if r["scenario"].startswith("4."):
            facts["salt_hashes_salted"] = int(r["hachages_calcules"])
        if r["scenario"].startswith("2."):
            facts["salt_cracked_nosalt"] = int(r["comptes_casses"])
    for r in salt:
        if r["scenario"].startswith("2."):
            n_accounts = int(r["comptes_testes"])
            facts["salt_multiplier"] = n_accounts
    facts.setdefault("salt_multiplier", 90)

    if challenge:
        n_crack = sum(1 for r in challenge if r["cracked"] in ("True", "true", True))
        facts["challenge_cracked"] = n_crack
        facts["challenge_total"] = len(challenge)

    for name in ("MD5", "SHA-1", "NTLM", "SHA-512"):
        if name in hps:
            facts.setdefault("legacy_hps", {})[name] = hps[name]

    cost = read_rows("cost_variation.csv")
    facts["cost_variation"] = [
        {"algorithme": r["algorithm"], "parametre": r["parametre"],
         "ms": float(r["avg_creation_ms"]),
         "temps_1M_s": float(r["temps_1M_candidats_s"])}
        for r in cost
    ]

    attacks = read_rows("attacks_results.csv")
    for r in attacks:
        if r["attack"].startswith("Regles") and r["profile"] == "variante":
            facts["rules_variante_rate"] = float(r["taux_percent"])
        if r["attack"] == "Dictionnaire" and r["profile"] == "variante":
            facts["dict_variante_rate"] = float(r["taux_percent"])
        if r["attack"].startswith("Hybride") and r["profile"] == "moyen":
            facts["hybrid_moyen_rate"] = float(r["taux_percent"])
        if r["attack"].startswith("Combinaison") and r["profile"] == "passphrase":
            facts["combo_passphrase_rate"] = float(r["taux_percent"])

    pepper = read_rows("pepper_analysis.csv")
    for r in pepper:
        if r["scenario"].startswith("B."):
            facts["pepper_cracked_unknown"] = int(r["casses"])
            facts["pepper_total"] = int(r["comptes_faibles"])

    rate = read_rows("rate_limit_analysis.csv")
    for r in rate:
        if r["scenario"].startswith("Rate-limit 5"):
            facts["rate_limited_readable"] = r["temps_lisible"]
        if r["scenario"].startswith("Hors ligne"):
            facts["offline_readable"] = r["temps_lisible"]

    zx = read_rows("zxcvbn_scores.csv")
    if zx:
        agg = {}
        for r in zx:
            agg.setdefault(r["profile"], []).append(int(r["zxcvbn_score"]))
        facts["zxcvbn_mean_by_profile"] = {
            p: round(sum(v) / len(v), 1) for p, v in agg.items()
        }

    recos = []

    if facts.get("argon2_slowdown"):
        recos.append({
            "titre": "Ne jamais stocker un mot de passe avec une fonction rapide",
            "detail": (
                f"SHA-256 permet ~{int(facts['sha_hps']):,} empreintes/seconde, "
                f"soit un cout de cassage derisoire. bcrypt est ~{facts.get('bcrypt_slowdown','?')}x "
                f"plus lent et Argon2id ~{facts['argon2_slowdown']}x plus lent par essai. "
                "Utiliser Argon2id (ou bcrypt/scrypt a defaut) comme fonction de "
                "derivation dediee, jamais SHA-256/MD5 seuls."
            ),
            "fondement": "benchmark_results.csv",
        })

    recos.append({
        "titre": "Saler chaque mot de passe avec un sel unique et aleatoire",
        "detail": (
            "Le sel n'empeche pas de tester un candidat, mais il annule les tables "
            f"precalculees et multiplie le cout d'attaque par le nombre de sels "
            f"distincts (x{facts.get('salt_multiplier',90)} dans ce labo). Un sel unique "
            "par utilisateur empeche aussi de voir que deux comptes partagent le meme "
            "mot de passe."
        ),
        "fondement": "salt_analysis.csv",
    })

    weak_rate = facts["recovery_by_profile"].get("faible")
    strong_rate = facts["recovery_by_profile"].get("fort")
    recos.append({
        "titre": "Interdire les mots de passe courants (listes de blocage)",
        "detail": (
            f"Les mots de passe faibles sont recuperes a {weak_rate}% par simple "
            f"dictionnaire, contre {strong_rate}% pour les mots de passe forts. "
            "Comparer tout nouveau mot de passe a une liste de blocage (top mots de "
            "passe fuites) avant de l'accepter."
        ),
        "fondement": "dictionary_results.csv",
    })

    d4 = bf.get("chiffres-4", {}).get("est_readable", "?")
    d6 = bf.get("chiffres-6", {}).get("est_readable", "?")
    d8 = bf.get("chiffres-8", {}).get("est_readable", "?")
    recos.append({
        "titre": "Exiger de la longueur et de l'entropie, pas seulement de la complexite",
        "detail": (
            "Chaque caractere supplementaire multiplie l'espace de recherche par la "
            "taille de l'alphabet. En SHA-256, casser un code purement numerique passe "
            f"d'environ {d4} (4 chiffres) a {d6} (6 chiffres) puis {d8} (8 chiffres). "
            "Imposer >= 12 caracteres melanges, ou mieux, des phrases de passe."
        ),
        "fondement": "bruteforce_results.csv",
    })

    if facts.get("rules_variante_rate") is not None:
        recos.append({
            "titre": "Se mefier des substitutions previsibles (leet) et des annees",
            "detail": (
                f"Les variantes de type p@ssw0rd resistent au dictionnaire brut "
                f"({facts.get('dict_variante_rate', 0):.0f}% casses) mais tombent des qu'on "
                f"ajoute des regles type Hashcat (capitalisation, leet, annees 1990-2026) : "
                f"{facts['rules_variante_rate']:.0f}% casses. De meme, l'attaque hybride "
                f"mot+2 chiffres retrouve {facts.get('hybrid_moyen_rate', 0):.0f}% des mots de "
                "passe moyens. Remplacer o par 0 ou ajouter 2024 n'ajoute PAS d'entropie reelle."
            ),
            "fondement": "attacks_results.csv",
        })

    if facts.get("cost_variation"):
        bc = [c for c in facts["cost_variation"] if c["algorithme"] == "bcrypt"]
        if len(bc) >= 2:
            lo, hi = bc[0], bc[-1]
            recos.append({
                "titre": "Regler le parametre de cout (et le reviser avec le materiel)",
                "detail": (
                    f"Augmenter le cout ralentit l'attaquant de facon reglable : bcrypt passe "
                    f"de {lo['ms']:.0f} ms ({lo['parametre']}) a {hi['ms']:.0f} ms "
                    f"({hi['parametre']}) par empreinte, soit un cout d'attaque multiplie "
                    f"d'autant. Choisir le cout le plus eleve supportable (~250 ms par "
                    "connexion est un bon ordre de grandeur), et le reviser dans le temps."
                ),
                "fondement": "cost_variation.csv",
            })

    if facts.get("legacy_hps"):
        leg = facts["legacy_hps"]
        worst = max(leg, key=leg.get)
        recos.append({
            "titre": "Bannir les empreintes rapides heritees (MD5, SHA-1, NTLM)",
            "detail": (
                f"MD5, SHA-1, NTLM et SHA-512 sont des fonctions generalistes extremement "
                f"rapides ({worst} mesure a ~{leg[worst]:,.0f} empreintes/s dans ce labo), "
                "sans cout de derivation ni sel integre. Elles n'ont rien a faire dans le "
                "stockage des mots de passe : elles servent ici de repoussoirs pour chiffrer "
                "l'ecart avec les KDF."
            ),
            "fondement": "benchmark_results.csv",
        })

    recos.append({
        "titre": "Ajouter des defenses hors-hachage (rate-limiting, MFA, poivre)",
        "detail": (
            "Le hachage protege la base volee, pas le service en ligne. Un rate-limiting "
            f"(5 essais / 15 min) transforme un dictionnaire parcouru en "
            f"{facts.get('offline_readable', 'quelques ms')} hors ligne en "
            f"{facts.get('rate_limited_readable', 'plusieurs jours')} en ligne. Ajouter un "
            f"poivre (pepper) secret stocke separement : dans ce labo, une fuite de la base "
            f"SANS le poivre ne casse plus aucun mot de passe faible "
            f"({facts.get('pepper_cracked_unknown', 0)}/{facts.get('pepper_total', 20)}). "
            "Completer par MFA et detection des fuites."
        ),
        "fondement": "rate_limit_analysis.csv, pepper_analysis.csv",
    })

    if facts.get("zxcvbn_mean_by_profile"):
        z = facts["zxcvbn_mean_by_profile"]
        recos.append({
            "titre": "Mesurer la force a l'inscription avec un estimateur (zxcvbn)",
            "detail": (
                f"Le score zxcvbn (0-4) separe nettement les profils : faible "
                f"{z.get('faible', '?')}, moyen {z.get('moyen', '?')}, variante leet "
                f"{z.get('variante', '?')}, fort {z.get('fort', '?')}, passphrase "
                f"{z.get('passphrase', '?')}. Les phrases de passe obtiennent le meilleur "
                "score grace a leur longueur, MAIS une phrase batie sur une petite liste "
                f"connue reste vulnerable : l'attaque par combinaison de 4 mots en casse "
                f"{facts.get('combo_passphrase_rate', 0):.0f}% dans ce labo. Une phrase n'est "
                "solide que si ses mots sont tires AU HASARD dans une GRANDE liste (Diceware). "
                "Refuser tout mot de passe en dessous d'un score 3 et afficher le temps de "
                "cassage estime a l'utilisateur."
            ),
            "fondement": "zxcvbn_scores.csv",
        })

    if facts.get("challenge_total"):
        recos.append({
            "titre": "Lecon du challenge final",
            "detail": (
                f"Sur le jeu inedit, {facts['challenge_cracked']}/{facts['challenge_total']} "
                "empreintes ont ete cassees : exclusivement des mots de passe communs, "
                "des codes PIN et quelques mots+chiffres, y compris sous bcrypt "
                "(ex. dragon, Maroc2024) : une fonction lente retarde mais ne sauve pas un "
                "mot de passe devinable. Seuls les mots de passe forts (aleatoires, "
                ">=11 caracteres) ont resiste, quel que soit l'algorithme. "
                "La robustesse vient de la COMBINAISON mot de passe fort + fonction lente + sel."
            ),
            "fondement": "challenge_results.csv",
        })

    os.makedirs(RESULTS_DIR, exist_ok=True)
    jpath = os.path.join(RESULTS_DIR, "recommendations.json")
    with open(jpath, "w", encoding="utf-8") as f:
        json.dump({"facts": facts, "recommendations": recos}, f,
                  ensure_ascii=False, indent=2)

    mpath = os.path.join(RESULTS_DIR, "recommendations.md")
    with open(mpath, "w", encoding="utf-8") as f:
        f.write("# Recommandations de securite (derivees des resultats)\n\n")
        f.write("Ces recommandations sont construites automatiquement a partir des "
                "mesures experimentales du labo. Les chiffres proviennent des fichiers "
                "de resultats CSV.\n\n")
        for i, r in enumerate(recos, start=1):
            f.write(f"## {i}. {r['titre']}\n\n")
            f.write(r["detail"] + "\n\n")
            f.write(f"*Fondement : {r['fondement']}*\n\n")

    print("Recommandations ecrites dans :")
    print(" -", mpath)
    print(" -", jpath)
    print(f"\n{len(recos)} recommandations generees a partir des resultats.")


if __name__ == "__main__":
    main()
