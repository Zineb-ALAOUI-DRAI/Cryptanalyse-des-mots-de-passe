import math
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LogNorm
import numpy as np
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(BASE_DIR, "..", "results")
FIG_DIR = os.path.join(RESULTS_DIR, "figures")

PROFILE_ORDER = ["faible", "moyen", "fort", "passphrase", "variante"]
PROFILE_LABELS = {"faible": "Faible", "moyen": "Moyen", "fort": "Fort",
                  "passphrase": "Passphrase", "variante": "Variante\n(leet)"}
ALGO_ORDER = ["sha256_nosalt", "sha256_salted", "bcrypt", "argon2"]
ALGO_LABELS = {
    "sha256_nosalt": "SHA-256\n(sans sel)", "sha256_salted": "SHA-256\n(avec sel)",
    "bcrypt": "bcrypt", "argon2": "Argon2id",
}
PALETTE = {
    "sha256_nosalt": "#E5533C", "sha256_salted": "#F2A541",
    "bcrypt": "#2E8B8B", "argon2": "#1F3864",
}
ATTACK_COLORS = {"Dictionnaire": "#1F3864", "Regles (type Hashcat)": "#2E8B8B",
                 "Hybride (mot + 2 chiffres)": "#E5533C", "Combinaison (4 mots)": "#9B5DE5"}
FAMILY_COLORS = {"rapide": "#E5533C", "kdf": "#1F3864"}


def savefig(fig, name):
    path = os.path.join(FIG_DIR, name)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print("Figure creee :", path)


def read(name):
    path = os.path.join(RESULTS_DIR, name)
    return pd.read_csv(path) if os.path.exists(path) else None


def chart_recovery(dict_df):
    rates = (dict_df.groupby(["profile", "hash_type"])["cracked"]
             .apply(lambda s: 100 * s.astype(str).isin(["True", "true"]).mean())
             .unstack().reindex(index=PROFILE_ORDER, columns=ALGO_ORDER))
    fig, ax = plt.subplots(figsize=(9, 5))
    rates.plot(kind="bar", ax=ax, color=[PALETTE[a] for a in ALGO_ORDER], width=0.8)
    ax.set_ylabel("Taux de recuperation (%)")
    ax.set_xlabel("Profil de mot de passe")
    ax.set_title("Taux de recuperation par profil et algorithme (dictionnaire)")
    ax.set_ylim(0, 108)
    ax.legend([ALGO_LABELS[a].replace("\n", " ") for a in ALGO_ORDER], title="Algorithme")
    ax.set_xticklabels([PROFILE_LABELS[p].replace("\n", " ") for p in PROFILE_ORDER],
                       rotation=0, fontsize=9)
    savefig(fig, "taux_recuperation.png")
    return rates


def chart_attacks(att_df):
    order = ["Dictionnaire", "Regles (type Hashcat)", "Hybride (mot + 2 chiffres)",
             "Combinaison (4 mots)"]
    pivot = (att_df.pivot(index="profile", columns="attack", values="taux_percent")
             .reindex(index=PROFILE_ORDER, columns=order))
    fig, ax = plt.subplots(figsize=(9, 5))
    pivot.plot(kind="bar", ax=ax, color=[ATTACK_COLORS[a] for a in order], width=0.8)
    ax.set_ylabel("Taux de recuperation (%)")
    ax.set_xlabel("Profil de mot de passe")
    ax.set_title("Dictionnaire vs regles vs hybride vs combinaison de mots")
    ax.set_ylim(0, 108)
    ax.legend(order, title="Attaque (SHA-256 sans sel)", fontsize=8)
    ax.set_xticklabels([PROFILE_LABELS[p].replace("\n", " ") for p in PROFILE_ORDER],
                       rotation=0, fontsize=9)
    savefig(fig, "attaques_comparees.png")


def chart_algos_panorama(bench_df):
    df = bench_df.copy()
    df = df.sort_values("hashes_per_second", ascending=True)
    colors = [FAMILY_COLORS.get(f, "#888") for f in df["famille"]]
    fig, ax = plt.subplots(figsize=(9, 5.5))
    ax.barh(df["algorithm"], df["hashes_per_second"], color=colors)
    ax.set_xscale("log")
    ax.set_xlabel("Empreintes par seconde (echelle log)")
    ax.set_title("Panorama des mecanismes : fonctions rapides vs KDF")
    handles = [plt.Rectangle((0, 0), 1, 1, color=FAMILY_COLORS["rapide"]),
               plt.Rectangle((0, 0), 1, 1, color=FAMILY_COLORS["kdf"])]
    ax.legend(handles, ["Rapide / herite (repoussoir)", "KDF (derivation lente)"],
              loc="lower right")
    for y, v in enumerate(df["hashes_per_second"]):
        ax.text(v * 1.1, y, f"{v:,.0f}", va="center", fontsize=8)
    ax.set_xlim(right=df["hashes_per_second"].max() * 4)
    savefig(fig, "algos_panorama.png")


def chart_speed(dict_df, brute_df):
    dict_rate = dict_df.groupby("hash_type")["attempts_per_sec"].mean()
    brute_rate = brute_df.groupby("hash_type")["attempts_per_sec"].mean()
    combined = pd.DataFrame({"Dictionnaire": dict_rate,
                             "Brute force": brute_rate}).reindex(ALGO_ORDER)
    fig, ax = plt.subplots(figsize=(8, 5))
    combined.plot(kind="bar", ax=ax, logy=True, color=["#1F3864", "#E5533C"])
    ax.set_ylabel("Essais par seconde (echelle log)")
    ax.set_xlabel("Algorithme")
    ax.set_title("Vitesse d'attaque par algorithme")
    ax.set_xticklabels([ALGO_LABELS[a].replace("\n", " ") for a in ALGO_ORDER], rotation=15)
    savefig(fig, "essais_par_seconde.png")
    return combined


def chart_bruteforce_lengths(brute_df):
    sha = brute_df[brute_df["hash_type"] == "sha256_nosalt"].copy()
    fig, ax = plt.subplots(figsize=(8.5, 5))
    styles = {"chiffres": ("#E5533C", "o"), "alphanum": ("#2E8B8B", "s"),
              "alphanum+symboles": ("#1F3864", "^")}
    for charset, (color, marker) in styles.items():
        sub = sha[sha["charset"] == charset].sort_values("length")
        if not sub.empty:
            ax.plot(sub["length"], sub["est_full_crack_s"], marker=marker,
                    label=charset, color=color, linewidth=2)
    ax.set_yscale("log")
    ax.set_ylabel("Temps estime pour tout casser (s, echelle log)")
    ax.set_xlabel("Longueur du mot de passe")
    ax.set_title("Explosion combinatoire : brute force SHA-256 selon longueur et alphabet")
    ax.grid(True, which="both", alpha=0.2)
    for sec, lbl in [(3600, "1 h"), (31557600, "1 an"), (31557600 * 1000, "1 millenaire")]:
        ax.axhline(sec, color="#999", ls="--", lw=0.8)
        ax.text(sha["length"].min(), sec * 1.3, lbl, fontsize=7, color="#666")
    ax.legend(title="Jeu de caracteres")
    savefig(fig, "bruteforce_longueurs.png")


def chart_benchmark(bench_df):
    df = bench_df.sort_values("avg_creation_ms")
    fig, ax = plt.subplots(figsize=(9.5, 5))
    x = range(len(df))
    width = 0.38
    ax.bar([i - width / 2 for i in x], df["avg_creation_ms"], width,
           label="Creation", color="#1F3864")
    ax.bar([i + width / 2 for i in x], df["avg_verification_ms"], width,
           label="Verification", color="#2E8B8B")
    ax.set_yscale("log")
    ax.set_xticks(list(x))
    ax.set_xticklabels(df["algorithm"], rotation=25, ha="right", fontsize=8)
    ax.set_ylabel("Temps moyen (ms, echelle log)")
    ax.set_title("Cout de creation et de verification par algorithme")
    ax.legend()
    savefig(fig, "benchmark_couts.png")


def chart_cost_resistance(cost_df):
    fig, ax = plt.subplots(figsize=(8.5, 5))
    for algo, color, marker in [("bcrypt", "#2E8B8B", "o"), ("argon2", "#1F3864", "s")]:
        sub = cost_df[cost_df["algorithm"] == algo]
        if sub.empty:
            continue
        ax.plot(sub["avg_creation_ms"], sub["temps_1M_candidats_s"], marker=marker,
                color=color, linewidth=2, label=algo)
        for _, r in sub.iterrows():
            ax.annotate(r["parametre"], (r["avg_creation_ms"], r["temps_1M_candidats_s"]),
                        fontsize=7, textcoords="offset points", xytext=(5, 4))
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel("Cout de hachage : creation d'une empreinte (ms, log)")
    ax.set_ylabel("Resistance : temps pour tester 1 M candidats (s, log)")
    ax.set_title("Compromis cout de hachage vs resistance au cassage")
    ax.grid(True, which="both", alpha=0.2)
    ax.legend(title="Algorithme")
    savefig(fig, "cout_resistance.png")


def chart_salt(salt_df):
    fig, ax = plt.subplots(figsize=(8.5, 5))
    labels = ["Sc.1\ntable", "Sc.2\nsans sel\n(table)",
              "Sc.3\navec sel\n(table)", "Sc.4\navec sel\n(recalcul)"]
    values = salt_df["hachages_calcules"].astype(float).tolist()
    plot_vals = [max(v, 0.5) for v in values]
    colors = ["#F2A541", "#2E8B8B", "#2E8B8B", "#E5533C"]
    ax.bar(labels[:len(plot_vals)], plot_vals, color=colors[:len(plot_vals)])
    ax.set_yscale("log")
    ax.set_ylabel("Hachages calcules (echelle log)")
    ax.set_title("Impact du sel : cout en hachages selon le scenario")
    for i, v in enumerate(values):
        ax.text(i, max(v, 0.5), f"{int(v):,}", ha="center", va="bottom", fontsize=9)
    savefig(fig, "salt_impact.png")


def chart_pepper(pep_df):
    fig, ax = plt.subplots(figsize=(8, 5))
    labels = ["A. Sel seul", "B. Sel + poivre\n(poivre inconnu)",
              "C. Sel + poivre\n(poivre fuite)"]
    vals = pep_df["casses"].astype(int).tolist()
    total = int(pep_df["comptes_faibles"].iloc[0])
    colors = ["#E5533C", "#2E8B8B", "#E5533C"]
    bars = ax.bar(labels[:len(vals)], vals, color=colors[:len(vals)])
    ax.set_ylim(0, total + 2)
    ax.set_ylabel(f"Comptes faibles casses (/{total})")
    ax.set_title("Sel vs poivre : effet d'une cle secrete stockee separement")
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.3, str(v), ha="center", fontsize=11)
    savefig(fig, "pepper_impact.png")


def chart_zxcvbn(zx_df):
    means = zx_df.groupby("profile")["zxcvbn_score"].mean().reindex(PROFILE_ORDER)
    fig, ax = plt.subplots(figsize=(8.5, 5))
    colors = ["#E5533C", "#F2A541", "#1F3864", "#2E8B8B", "#9B5DE5"]
    bars = ax.bar([PROFILE_LABELS[p].replace("\n", " ") for p in PROFILE_ORDER],
                  means.values, color=colors)
    ax.set_ylim(0, 4.4)
    ax.set_ylabel("Score zxcvbn moyen (0-4)")
    ax.set_title("Score de robustesse estime (zxcvbn) par profil")
    for b, v in zip(bars, means.values):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.08, f"{v:.1f}", ha="center", fontsize=10)
    savefig(fig, "zxcvbn_scores.png")


def chart_crack_time(bench_df):
    alphabet = 72
    lengths = [6, 8, 10, 12, 14]
    algos = ["SHA-256", "SHA-512", "bcrypt", "Argon2id"]
    hps = {r["algorithm"]: float(r["hashes_per_second"]) for _, r in bench_df.iterrows()}
    hps.setdefault("SHA-256", 1e6)
    mat = np.zeros((len(algos), len(lengths)))
    for i, a in enumerate(algos):
        rate = hps.get(a, 1e6)
        for j, L in enumerate(lengths):
            space = alphabet ** L
            mat[i, j] = (space / 2) / rate
    fig, ax = plt.subplots(figsize=(9, 4.5))
    im = ax.imshow(mat, cmap="RdYlGn", norm=LogNorm(vmin=1, vmax=mat.max()), aspect="auto")
    ax.set_xticks(range(len(lengths))); ax.set_xticklabels([f"{L} car." for L in lengths])
    ax.set_yticks(range(len(algos))); ax.set_yticklabels(algos)
    ax.set_xlabel("Longueur du mot de passe (alphabet ~72 symboles)")
    ax.set_title("Temps de cassage estime (brute force hors ligne)")
    for i in range(len(algos)):
        for j in range(len(lengths)):
            ax.text(j, i, human_short(mat[i, j]), ha="center", va="center",
                    fontsize=7.5, color="black")
    cbar = fig.colorbar(im, ax=ax)
    cbar.set_label("Secondes (echelle log)")
    savefig(fig, "temps_cassage.png")


def human_short(s):
    if s < 60: return f"{s:.0f}s"
    if s < 3600: return f"{s/60:.0f}min"
    if s < 86400: return f"{s/3600:.0f}h"
    if s < 31557600: return f"{s/86400:.0f}j"
    y = s / 31557600
    if y < 1e3: return f"{y:.0f}a"
    if y < 1e6: return f"{y/1e3:.0f}k a"
    if y < 1e9: return f"{y/1e6:.0f}M a"
    return f"{y:.0e}a"


def chart_challenge(chal_df):
    chal_df = chal_df.copy()
    chal_df["cracked_bool"] = chal_df["cracked"].astype(str).isin(["True", "true"])
    by = chal_df.groupby("hash_type")["cracked_bool"].agg(["sum", "count"])
    order = [a for a in ["sha256_nosalt", "sha256_salted", "sha512", "pbkdf2",
                         "scrypt", "bcrypt", "argon2"] if a in by.index]
    by = by.reindex(order)
    fig, ax = plt.subplots(figsize=(8.5, 5))
    resisted = by["count"] - by["sum"]
    xpos = range(len(by.index))
    ax.bar(xpos, by["sum"], label="Cassees", color="#E5533C")
    ax.bar(xpos, resisted, bottom=by["sum"], label="Resistantes", color="#1F3864")
    ax.set_ylabel("Nombre d'empreintes")
    ax.set_title("Challenge final : empreintes cassees vs resistantes par type")
    ax.set_xticks(list(xpos))
    labels = {"sha256_nosalt": "SHA-256", "sha256_salted": "SHA-256+sel",
              "sha512": "SHA-512", "pbkdf2": "PBKDF2", "scrypt": "scrypt",
              "bcrypt": "bcrypt", "argon2": "Argon2id"}
    ax.set_xticklabels([labels.get(a, a) for a in by.index], rotation=15, fontsize=8)
    ax.legend()
    savefig(fig, "challenge_resultats.png")


def write_tableau(rates, combined):
    table = pd.DataFrame({
        "Taux recup. faible (%)": rates.loc["faible"],
        "Taux recup. moyen (%)": rates.loc["moyen"],
        "Taux recup. fort (%)": rates.loc["fort"],
        "Taux recup. passphrase (%)": rates.loc["passphrase"],
        "Taux recup. variante (%)": rates.loc["variante"],
        "Essais/s (dictionnaire)": combined["Dictionnaire"],
        "Essais/s (brute force)": combined["Brute force"],
    }).reindex(ALGO_ORDER)
    table.index.name = "Algorithme"
    path = os.path.join(RESULTS_DIR, "tableau_recapitulatif.csv")
    table.round(1).to_csv(path)
    print("Tableau cree :", path)


def main():
    os.makedirs(FIG_DIR, exist_ok=True)
    dict_df = read("dictionary_results.csv")
    brute_df = read("bruteforce_results.csv")
    bench_df = read("benchmark_results.csv")

    rates = chart_recovery(dict_df)
    combined = chart_speed(dict_df, brute_df)
    chart_bruteforce_lengths(brute_df)
    chart_benchmark(bench_df)
    chart_algos_panorama(bench_df)
    chart_crack_time(bench_df)
    write_tableau(rates, combined)

    for name, fn in [("attacks_results.csv", chart_attacks),
                     ("cost_variation.csv", chart_cost_resistance),
                     ("salt_analysis.csv", chart_salt),
                     ("pepper_analysis.csv", chart_pepper),
                     ("zxcvbn_scores.csv", chart_zxcvbn),
                     ("challenge_results.csv", chart_challenge)]:
        df = read(name)
        if df is not None:
            fn(df)

    print("\nToutes les figures sont dans :", FIG_DIR)


if __name__ == "__main__":
    main()
