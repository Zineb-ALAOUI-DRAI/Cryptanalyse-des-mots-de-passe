import csv
import hashlib
import os
import secrets
import time

from tqdm import tqdm

from hashing import (
    md5, sha1, ntlm, sha512, pbkdf2, scrypt,
    make_bcrypt, make_argon2_custom, verify_bcrypt, verify_argon2,
    verify_pbkdf2, verify_scrypt,
    BCRYPT_ROUNDS, ARGON2_TIME_COST, ARGON2_MEMORY_COST, ARGON2_PARALLELISM,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "..", "data")
RESULTS_DIR = os.path.join(BASE_DIR, "..", "results")

REPEATS = 3
SAMPLE_FAST = 30
SAMPLE_SLOW = 8
BENCH_SPACE = 1_000_000


def load_passwords():
    with open(os.path.join(DATA_DIR, "dataset.csv"), newline="", encoding="utf-8") as f:
        return [row["password"] for row in csv.DictReader(f)]


def bench(name, passwords, create_fn, verify_fn):
    creation_times, verification_times = [], []
    for pwd in tqdm(passwords, desc=f"Benchmark {name}", unit="mdp", ncols=100, leave=False):
        start = time.perf_counter()
        for _ in range(REPEATS):
            stored = create_fn(pwd)
        creation_times.append((time.perf_counter() - start) / REPEATS)
        stored = create_fn(pwd)
        start = time.perf_counter()
        for _ in range(REPEATS):
            if not verify_fn(pwd, stored):
                raise RuntimeError(f"Echec de verification : {name}")
        verification_times.append((time.perf_counter() - start) / REPEATS)
    avg_creation = sum(creation_times) / len(creation_times)
    avg_verification = sum(verification_times) / len(verification_times)
    return {
        "avg_creation_ms": round(avg_creation * 1000, 4),
        "avg_verification_ms": round(avg_verification * 1000, 4),
        "hashes_per_second": round(1 / avg_creation, 2) if avg_creation else float("inf"),
    }


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    passwords = load_passwords()
    fast_sample = passwords[:SAMPLE_FAST]
    slow_sample = passwords[:SAMPLE_SLOW]

    def salted(hfn):
        def create(pwd):
            salt = secrets.token_bytes(16)
            return (salt, hfn(pwd, salt))
        def verify(pwd, stored):
            salt, digest = stored
            return hfn(pwd, salt) == digest
        return create, verify

    sha256_salt_create, sha256_salt_verify = salted(
        lambda p, s: hashlib.sha256(s + p.encode()).hexdigest())
    pbkdf2_create, pbkdf2_verify = salted(lambda p, s: pbkdf2(p, s))
    scrypt_create, scrypt_verify = salted(lambda p, s: scrypt(p, s))

    algorithms = [
        ("MD5", "rapide", fast_sample,
         md5, lambda p, h: md5(p) == h),
        ("SHA-1", "rapide", fast_sample,
         sha1, lambda p, h: sha1(p) == h),
        ("NTLM", "rapide", fast_sample,
         ntlm, lambda p, h: ntlm(p) == h),
        ("SHA-256", "rapide", fast_sample,
         lambda p: hashlib.sha256(p.encode()).hexdigest(),
         lambda p, h: hashlib.sha256(p.encode()).hexdigest() == h),
        ("SHA-256 + Salt", "rapide", fast_sample, sha256_salt_create, sha256_salt_verify),
        ("SHA-512", "rapide", fast_sample,
         sha512, lambda p, h: sha512(p) == h),
        ("PBKDF2-HMAC-SHA256", "kdf", slow_sample, pbkdf2_create, pbkdf2_verify),
        ("scrypt", "kdf", slow_sample, scrypt_create, scrypt_verify),
        ("bcrypt", "kdf", slow_sample, make_bcrypt, verify_bcrypt),
        ("Argon2id", "kdf", slow_sample,
         lambda p: make_argon2_custom(p, ARGON2_TIME_COST, ARGON2_MEMORY_COST),
         verify_argon2),
    ]

    results = []
    for name, famille, sample, create_fn, verify_fn in algorithms:
        print(f"Benchmark : {name} ({famille}, {len(sample)} mdp) ...")
        r = bench(name, sample, create_fn, verify_fn)
        r.update({"algorithm": name, "famille": famille})
        results.append(r)

    path = os.path.join(RESULTS_DIR, "benchmark_results.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["algorithm", "famille", "avg_creation_ms",
                                          "avg_verification_ms", "hashes_per_second"])
        w.writeheader()
        w.writerows(results)

    print("\n=== Variation des parametres de cout ===")
    sample = passwords[:SAMPLE_SLOW]
    cost_rows = []

    def measure_create(create_fn, label, algo):
        times = []
        for pwd in sample:
            start = time.perf_counter()
            create_fn(pwd)
            times.append(time.perf_counter() - start)
        avg = sum(times) / len(times)
        hps = 1 / avg if avg else float("inf")
        cost_rows.append({
            "algorithm": algo, "parametre": label,
            "avg_creation_ms": round(avg * 1000, 4),
            "hashes_per_second": round(hps, 2),
            "temps_1M_candidats_s": round(BENCH_SPACE / hps, 2) if hps else float("inf"),
        })
        print(f"  {algo:<9} {label:<22} {avg*1000:8.2f} ms  "
              f"{hps:10.1f} h/s  resiste {BENCH_SPACE/hps:,.0f}s pour 1M")

    for rounds in (8, 10, 12):
        measure_create(lambda p, r=rounds: make_bcrypt(p, rounds=r),
                       f"rounds={rounds}", "bcrypt")
    for t, m in ((1, 8192), (2, 8192), (3, 16384), (4, 65536)):
        measure_create(lambda p, t=t, m=m: make_argon2_custom(p, t, m),
                       f"t={t}, m={m} Kio", "argon2")

    cpath = os.path.join(RESULTS_DIR, "cost_variation.csv")
    with open(cpath, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["algorithm", "parametre", "avg_creation_ms",
                                          "hashes_per_second", "temps_1M_candidats_s"])
        w.writeheader()
        w.writerows(cost_rows)

    print("\n=== COMPARAISON DES ALGORITHMES ===")
    for r in results:
        print(f"  {r['algorithm']:<20} {r['famille']:<7} "
              f"{r['hashes_per_second']:>14,.0f} h/s")
    print(f"\nResultats : {path}\n          : {cpath}")


if __name__ == "__main__":
    main()
