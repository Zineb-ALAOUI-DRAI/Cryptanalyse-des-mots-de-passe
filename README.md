# Sujet 5 — Cryptanalyse des mots de passe

Comparaison expérimentale des stratégies de **cassage** (dictionnaire, règles de
mutation type Hashcat, attaque hybride, brute force) et des **protections** (sel,
poivre, rate-limiting, PBKDF2, scrypt, bcrypt, Argon2id), face à un panel complet de
mécanismes de hachage — des fonctions rapides héritées (MD5, SHA-1, NTLM, SHA-256,
SHA-512) aux fonctions de dérivation modernes. Base unique de **90 comptes**
synthétiques répartis en 5 profils. Tout est reproductible et consultable dans un
tableau de bord Streamlit.

> **Cadre** : données **synthétiques** de laboratoire uniquement. Aucune attaque
> contre de vrais comptes. But pédagogique.

---

## 1. Installation

```bash
# (recommandé) créer un environnement virtuel
python -m venv venv
# Windows : venv\Scripts\activate
# Linux/macOS : source venv/bin/activate

pip install -r requirements.txt
```

## 2. Reproduire toutes les expériences

Depuis la racine du projet (`pwd_lab/`) :

```bash
python src/run_all.py
```

Ce pipeline exécute, dans l'ordre, les 9 étapes et régénère **tous** les
résultats (`results/`), figures (`results/figures/`) et recommandations.
Durée indicative : ~5 à 6 minutes sur un ordinateur portable.

Chaque étape s'annonce en console, et les attaques affichent une **barre de
progression en direct** (avancement, essais/seconde, et compteur cassés/total)
grâce à `tqdm`.

## 3. Ouvrir le tableau de bord

```bash
python -m streamlit run dashboard/app.py
```

> Sous Windows, si la commande `streamlit` seule renvoie
> « *The term 'streamlit' is not recognized* », utilisez toujours la forme
> `python -m streamlit run ...` (elle fonctionne même quand le dossier Scripts
> n'est pas dans le PATH). Pensez à activer le venv au préalable :
> `venv\Scripts\activate`.

Onglets : Vue d'ensemble · Jeu de données · Attaque dictionnaire · **Attaques
avancées** (règles / hybride / combinaison) · Brute force · **Temps de cassage estimé**
(interactif) · Benchmark algorithmes · Impact du sel · **Protections** (poivre /
rate-limiting / zxcvbn) · Challenge final · Recommandations · À propos.

---

## 4. Choix méthodologiques (important)

### Base de données **unique**
Le projet n'utilise qu'**une** base : `data/dataset.csv` (90 comptes =
20 faibles / 20 moyens / 20 forts / 15 passphrases / 15 variantes « leet »),
générée par `src/make_dataset.py` avec une graine fixe (`seed=42`), donc
**reproductible**. Les deux profils ajoutés (passphrases et variantes `p@ssw0rd`)
servent à tester les **règles de mutation**. Chaque compte stocke les empreintes de
**tous** les mécanismes (MD5, SHA-1, NTLM, SHA-256 sans/avec sel, SHA-512, PBKDF2,
scrypt, bcrypt, Argon2id).

### Paramètres de hachage **centralisés**
Tous les scripts importent `src/hashing.py`, **seule source de vérité** pour les
fonctions et les paramètres de coût (bcrypt `rounds=8`, Argon2id
`time_cost=2, memory_cost=8192`, scrypt `n=2**14`, PBKDF2 `200 000` itérations).
Le module fait aussi varier ces coûts (bcrypt 8/10/12, Argon2id time/memory) pour
tracer le compromis coût vs résistance. NTLM repose sur une implémentation MD4 en
Python pur (OpenSSL 3 n'expose plus MD4). Ces coûts sont **volontairement réduits**
pour un labo sur portable ; ils ne changent pas les conclusions qualitatives.

### Échantillonnage des fonctions lentes
SHA-256 (rapide) est testé sur les 90 comptes ; bcrypt et Argon2 (lents) sur un
échantillon (3 comptes par profil), choix assumé et documenté dans le code.

### Jeu du **challenge final** (substitution)
Le cahier des charges prévoit un challenge sur des empreintes inédites fournies
par l'enseignant. Ce jeu n'étant pas disponible, `src/make_challenge.py` génère
un **jeu de substitution** clairement documenté : des empreintes inédites qui
**simulent** celles de l'enseignant (graine différente `seed=1337`, mélange de
difficultés, plusieurs types d'empreintes). Le script `src/challenge.py` ne
connaît **que** les empreintes (`data/challenge_hashes.csv`) ; la solution
(`data/challenge_solution.csv`) est gardée à part et ne sert qu'à **vérifier**.

---

## 5. Structure du projet

```
pwd_lab/
├── data/
│   ├── dataset.csv               # BASE UNIQUE : 90 comptes synthétiques
│   ├── wordlist.txt              # dictionnaire d'attaque
│   ├── challenge_hashes.csv      # empreintes du challenge (vue attaquant)
│   └── challenge_solution.csv    # vérité terrain du challenge (vérification)
├── src/
│   ├── hashing.py                # primitives + paramètres partagés (source unique)
│   ├── make_dataset.py           # génère dataset.csv (90 comptes) + wordlist.txt
│   ├── make_challenge.py         # génère le jeu de challenge (substitution)
│   ├── cracker.py                # dictionnaire, règles, hybride, combinaison + brute force (4-10)
│   ├── benchmark.py              # 10 algos + variation de coût (bcrypt/argon2)
│   ├── salt_analysis.py          # impact du sel (tables arc-en-ciel vs recalcul)
│   ├── protection.py             # sel vs poivre, rate-limiting, score zxcvbn
│   ├── challenge.py              # cassage du jeu de challenge
│   ├── recommendations.py        # recommandations dérivées des résultats
│   ├── visualize.py              # figures + tableau de synthèse
│   └── run_all.py                # pipeline complet reproductible (9 étapes)
├── results/
│   ├── dictionary_results.csv    # user, profile, hash_type, cracked, ...
│   ├── attacks_results.csv       # dictionnaire / règles / hybride / combinaison par profil
│   ├── bruteforce_results.csv    # ... + length, coverage_percent, est_full_crack_s
│   ├── benchmark_results.csv     # + cost_variation.csv
│   ├── salt_analysis.csv
│   ├── pepper_analysis.csv       # + rate_limit_analysis.csv, zxcvbn_scores.csv
│   ├── challenge_results.csv
│   ├── tableau_recapitulatif.csv
│   ├── recommendations.md / .json
│   └── figures/*.png             # 12 figures
├── dashboard/
│   └── app.py                    # tableau de bord Streamlit unifié (12 onglets)
├── requirements.txt
└── README.md
```

## 6. Schémas des fichiers de résultats

| Fichier | Colonnes |
|---|---|
| `dictionary_results.csv` | user, profile, hash_type, cracked, password_found, attempts, time_s, attempts_per_sec |
| `attacks_results.csv` | attack, profile, comptes, casses, taux_percent, n_candidats, temps_s |
| `bruteforce_results.csv` | hash_type, charset, length, space_size, cracked, password_found, attempts, time_s, attempts_per_sec, coverage_percent, est_full_crack_s |
| `benchmark_results.csv` | algorithm, famille, avg_creation_ms, avg_verification_ms, hashes_per_second |
| `cost_variation.csv` | algorithm, parametre, avg_creation_ms, hashes_per_second, temps_1M_candidats_s |
| `salt_analysis.csv` | scenario, cible, comptes_testes, comptes_casses, hachages_calcules, recherches_table, temps_s, commentaire |
| `pepper_analysis.csv` | scenario, poivre_connu, comptes_faibles, casses, commentaire |
| `rate_limit_analysis.csv` | scenario, essais_par_seconde, candidats, temps_total_s, temps_lisible |
| `zxcvbn_scores.csv` | user, profile, longueur, zxcvbn_score, guesses_log10, temps_sha256, temps_argon2id, casse_reellement |
| `challenge_results.csv` | challenge_id, hash_type, cracked, password_found, method, attempts, time_s, attempts_per_sec, correct |

## 7. Lancer une étape isolée

Chaque script est autonome (depuis la racine `pwd_lab/`) :

```bash
python src/make_dataset.py      # (re)générer la base (90 comptes, 5 profils)
python src/make_challenge.py    # générer le jeu de challenge
python src/cracker.py           # dictionnaire, règles, hybride, combinaison + brute force
python src/benchmark.py         # 10 algos + variation de coût
python src/salt_analysis.py     # impact du sel
python src/protection.py        # poivre, rate-limiting, score zxcvbn
python src/challenge.py         # résoudre le challenge
python src/recommendations.py   # recommandations
python src/visualize.py         # figures + tableau de synthèse
```
