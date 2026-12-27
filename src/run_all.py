import os
import runpy
import sys
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

STEPS = [
    ("make_dataset.py",     "Generation de la base (90 comptes, 5 profils) + dictionnaire"),
    ("make_challenge.py",   "Generation du jeu de challenge (empreintes inedites)"),
    ("cracker.py",          "Attaques : dictionnaire, regles, hybride + brute force (4-10)"),
    ("benchmark.py",        "Benchmark de tous les algos + variation de cout"),
    ("salt_analysis.py",    "Impact du sel (tables arc-en-ciel vs recalcul par sel)"),
    ("protection.py",       "Protections : sel vs poivre, rate-limiting, score zxcvbn"),
    ("challenge.py",        "Challenge final : cassage du jeu inedit"),
    ("recommendations.py",  "Recommandations de securite derivees des resultats"),
    ("visualize.py",        "Figures + tableau de synthese"),
]


def main():
    sys.path.insert(0, BASE_DIR)
    total = len(STEPS)
    t_global = time.perf_counter()
    for i, (step, desc) in enumerate(STEPS, start=1):
        print("\n" + "=" * 72)
        print(f">>> ETAPE {i}/{total} : {desc}")
        print(f"    ({step})")
        print("=" * 72, flush=True)
        start = time.perf_counter()
        runpy.run_path(os.path.join(BASE_DIR, step), run_name="__main__")
        print(f"<<< Etape {i}/{total} terminee en {time.perf_counter() - start:.1f}s", flush=True)
    print("\n" + "=" * 72)
    print(f"PIPELINE COMPLET TERMINE en {time.perf_counter() - t_global:.1f}s. "
          f"Resultats dans results/.")
    print("=" * 72)


if __name__ == "__main__":
    main()
