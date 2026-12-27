import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(
    page_title="CYBERLAB | Cryptanalyse des mots de passe",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RESULTS = ROOT / "results"
FIGS = RESULTS / "figures"

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Space+Grotesk:wght@500;600;700&display=swap');
:root{--bg:#080d18;--panel:#101a2b;--border:rgba(148,163,184,.13);--text:#edf3ff;--muted:#8ea1bb;}
html,body,[class*="css"]{font-family:'Inter',sans-serif;}
.stApp{background:radial-gradient(ellipse at 10% 0%,rgba(56,189,248,.09),transparent 35%),radial-gradient(ellipse at 90% 10%,rgba(167,139,250,.08),transparent 35%),var(--bg);color:var(--text);}
header[data-testid="stHeader"]{background:transparent;}
.block-container{max-width:1450px;padding-top:2rem;padding-bottom:3rem;}
[data-testid="stSidebar"]{background:#0b1322;border-right:1px solid var(--border);}
[data-testid="stSidebar"] *{color:var(--text);}
h1,h2,h3{font-family:'Space Grotesk',sans-serif !important;color:var(--text) !important;}
p,label,span{color:var(--text);}
.hero{background:linear-gradient(120deg,#142b49,#171b39 60%,#20204a);border:1px solid rgba(56,189,248,.22);border-radius:22px;padding:32px;margin-bottom:25px;position:relative;overflow:hidden;}
.hero:after{content:" ";position:absolute;width:260px;height:260px;right:-70px;top:-100px;border-radius:50%;background:rgba(56,189,248,.13);filter:blur(3px);}
.eyebrow{color:#7dd3fc;font-size:11px;letter-spacing:3px;font-weight:800;text-transform:uppercase;}
.hero-title{font-family:'Space Grotesk',sans-serif;font-size:34px;line-height:1.2;font-weight:800;margin:12px 0;color:white;}
.hero-description{color:#b8c9df;font-size:14px;max-width:720px;line-height:1.8;}
.metric-card{background:linear-gradient(145deg,#142239,#101a2b);border:1px solid var(--border);border-radius:17px;padding:20px;min-height:132px;box-shadow:0 8px 30px rgba(0,0,0,.13);}
.metric-label{color:#91a6c1;font-size:12px;font-weight:600;letter-spacing:.5px;}
.metric-value{color:white;font-family:'Space Grotesk',sans-serif;font-size:29px;font-weight:700;margin-top:12px;}
.metric-note{color:#7dd3fc;font-size:11px;margin-top:5px;}
.section-heading{font-family:'Space Grotesk',sans-serif;font-size:21px;font-weight:700;margin:27px 0 15px;color:#f1f5ff;}
.panel{background:#101a2b;border:1px solid var(--border);border-radius:17px;padding:20px;margin-bottom:15px;}
.panel-title{font-size:14px;font-weight:700;color:#e7efff;margin-bottom:5px;}
.panel-subtitle{color:#8298b5;font-size:11px;margin-bottom:16px;}
.info-box{background:rgba(56,189,248,.07);border-left:3px solid #38bdf8;padding:15px 18px;border-radius:8px;color:#bfd5ed;font-size:13px;line-height:1.7;margin:15px 0;}
.reco-box{background:rgba(52,211,153,.06);border-left:3px solid #34d399;padding:15px 18px;border-radius:8px;color:#cfeede;font-size:13px;line-height:1.7;margin:12px 0;}
.footer{border-top:1px solid var(--border);margin-top:45px;padding-top:18px;color:#71839c;font-size:11px;text-align:center;}
div[data-testid="stDataFrame"]{border:1px solid var(--border);border-radius:12px;}
.stTabs [data-baseweb="tab-list"]{gap:12px;}
.stTabs [data-baseweb="tab"]{background:#111d30;border-radius:9px;padding:10px 18px;}
.stTabs [aria-selected="true"]{background:#183b5b !important;}
</style>
""", unsafe_allow_html=True)

ALGO_LABELS = {
    "md5": "MD5 (herite)", "sha1": "SHA-1 (herite)", "ntlm": "NTLM (Windows)",
    "sha256_nosalt": "SHA-256 (sans sel)", "sha256_salted": "SHA-256 (avec sel)",
    "sha512": "SHA-512", "pbkdf2": "PBKDF2-HMAC-SHA256", "scrypt": "scrypt",
    "bcrypt": "bcrypt", "argon2": "Argon2id",
}
PROFILE_ORDER = ["faible", "moyen", "fort", "passphrase", "variante"]
PROFILE_DISPLAY = {"faible": "Faible", "moyen": "Moyen", "fort": "Fort",
                   "passphrase": "Passphrase", "variante": "Variante (leet)"}
COLORS = {"Faible": "#fb7185", "Moyen": "#fbbf24", "Fort": "#34d399",
          "Passphrase": "#38bdf8", "Variante (leet)": "#a78bfa"}
ALGO_COLORS = {"sha256_nosalt": "#fb7185", "sha256_salted": "#fbbf24",
               "bcrypt": "#38bdf8", "argon2": "#34d399"}


@st.cache_data
def load_all():
    data = {}
    ds = pd.read_csv(DATA / "dataset.csv")
    ds["length"] = ds["password"].astype(str).str.len()
    ds["profile_aff"] = ds["profile"].map(PROFILE_DISPLAY)
    data["dataset"] = ds

    dic = pd.read_csv(RESULTS / "dictionary_results.csv")
    dic["cracked_bool"] = dic["cracked"].astype(str).isin(["True", "true"])
    dic["algo_label"] = dic["hash_type"].map(ALGO_LABELS)
    data["dictionary"] = dic

    data["benchmark"] = pd.read_csv(RESULTS / "benchmark_results.csv")

    bf = pd.read_csv(RESULTS / "bruteforce_results.csv")
    bf["cracked_bool"] = bf["cracked"].astype(str).isin(["True", "true"])
    data["bruteforce"] = bf

    for key, fname in [("salt", "salt_analysis.csv"), ("challenge", "challenge_results.csv"),
                       ("attacks", "attacks_results.csv"), ("cost", "cost_variation.csv"),
                       ("pepper", "pepper_analysis.csv"), ("rate", "rate_limit_analysis.csv"),
                       ("zxcvbn", "zxcvbn_scores.csv")]:
        p = RESULTS / fname
        data[key] = pd.read_csv(p) if p.exists() else None

    rp = RESULTS / "recommendations.json"
    data["reco"] = json.loads(rp.read_text(encoding="utf-8")) if rp.exists() else None
    return data


try:
    D = load_all()
except Exception as e:
    st.error(f"Erreur de chargement des resultats : {e}\n\n"
             "Lance d'abord le pipeline : `python src/run_all.py`")
    st.stop()


def style_chart(fig, height=350):
    fig.update_layout(
        height=height, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#c6d5e8", family="Inter"),
        margin=dict(l=15, r=15, t=45, b=15),
        legend=dict(bgcolor="rgba(0,0,0,0)", orientation="h", y=1.14),
        xaxis=dict(gridcolor="rgba(148,163,184,.08)", zerolinecolor="rgba(148,163,184,.08)"),
        yaxis=dict(gridcolor="rgba(148,163,184,.08)", zerolinecolor="rgba(148,163,184,.08)"),
    )
    return fig


def hero(title, description, tag="PASSWORD SECURITY RESEARCH"):
    st.markdown(f"""<div class="hero"><div class="eyebrow">{tag}</div>
    <div class="hero-title">{title}</div>
    <div class="hero-description">{description}</div></div>""", unsafe_allow_html=True)


def metric_card(label, value, note):
    st.markdown(f"""<div class="metric-card"><div class="metric-label">{label}</div>
    <div class="metric-value">{value}</div><div class="metric-note">{note}</div></div>""",
                unsafe_allow_html=True)


def fmt_duration(s):
    s = float(s)
    if s < 1: return f"{s*1000:.1f} ms"
    if s < 60: return f"{s:.1f} s"
    if s < 3600: return f"{s/60:.1f} min"
    if s < 86400: return f"{s/3600:.1f} h"
    if s < 31557600: return f"{s/86400:.1f} jours"
    y = s / 31557600
    return f"{y:.1f} ans" if y < 1000 else f"{y/100:.0f} siecles"


with st.sidebar:
    st.markdown("""<div style="padding:12px 0 25px">
    <div style="font-size:29px">◈ <b style="color:#7dd3fc">CYBER</b><b>LAB</b></div>
    <div style="color:#8095b1;font-size:10px;letter-spacing:2px">CRYPTANALYSE DES MOTS DE PASSE</div>
    </div>""", unsafe_allow_html=True)
    st.markdown("### NAVIGATION")
    page = st.radio("Menu", [
        "Vue d'ensemble", "Jeu de donnees", "Attaque dictionnaire",
        "Attaques avancees", "Brute force", "Temps de cassage estime",
        "Benchmark algorithmes", "Impact du sel", "Protections",
        "Challenge final", "Recommandations", "A propos",
    ], label_visibility="collapsed")
    st.divider()
    st.markdown("""<div class="panel"><div class="metric-label">BASE UNIQUE</div>
    <div style="color:#34d399;font-weight:700;margin-top:8px">● 90 COMPTES SYNTHETIQUES</div>
    <div style="color:#8ea1bb;font-size:11px;margin-top:8px">20 faibles · 20 moyens · 20 forts<br>15 passphrases · 15 variantes leet</div>
    </div>""", unsafe_allow_html=True)
    st.caption("SUJET 5 · DONNEES DE LABORATOIRE · 2026")

ds = D["dataset"]
dic = D["dictionary"]
bench = D["benchmark"]
bf = D["bruteforce"]

if page == "Vue d'ensemble":
    hero("Cryptanalyse des mots de passe",
         "Comparaison experimentale des strategies de cassage (dictionnaire, brute force) "
         "et des protections (sel, bcrypt, Argon2id), sur une base unique de 90 comptes "
         "synthetiques. Tous les chiffres proviennent des experiences du labo.")

    sha = dic[dic["hash_type"] == "sha256_nosalt"]
    recovered = int(sha["cracked_bool"].sum())
    total = sha["user"].nunique()
    rate = 100 * recovered / total if total else 0
    chal_rate = ""
    if D["challenge"] is not None:
        cc = D["challenge"]["cracked"].astype(str).isin(["True", "true"]).sum()
        chal_rate = f"{cc}/{len(D['challenge'])}"

    c1, c2, c3, c4 = st.columns(4)
    with c1: metric_card("COMPTES", total, "Base synthetique unique")
    with c2: metric_card("ALGORITHMES", len(bench), "Mecanismes evalues")
    with c3: metric_card("RECUP. DICTIONNAIRE", f"{rate:.0f}%", "SHA-256 sans sel")
    with c4: metric_card("CHALLENGE CASSE", chal_rate or "—", "Empreintes inedites")

    st.markdown('<div class="section-heading">Repartition et performances</div>', unsafe_allow_html=True)
    left, right = st.columns([1.1, 1])
    with left:
        counts = ds["profile_aff"].value_counts().reindex(
            [PROFILE_DISPLAY[p] for p in PROFILE_ORDER], fill_value=0)
        fig = go.Figure(go.Pie(labels=counts.index, values=counts.values, hole=.68,
            marker=dict(colors=[COLORS[x] for x in counts.index], line=dict(color="#101a2b", width=4)),
            textinfo="label+percent"))
        fig.update_layout(annotations=[dict(text=f"{int(counts.sum())}<br><span style='font-size:10px'>COMPTES</span>",
            x=.5, y=.5, showarrow=False, font=dict(size=22, color="white"))])
        st.markdown('<div class="panel"><div class="panel-title">Repartition par profil</div>'
                    '<div class="panel-subtitle">Classification par robustesse</div>', unsafe_allow_html=True)
        st.plotly_chart(style_chart(fig, 330), use_container_width=True)
        st.markdown('</div>', unsafe_allow_html=True)
    with right:
        fig = px.bar(bench, x="algorithm", y="hashes_per_second", color="algorithm", log_y=True,
                     color_discrete_sequence=["#fb7185", "#fbbf24", "#38bdf8", "#34d399"])
        fig.update_layout(showlegend=False)
        fig.update_yaxes(title="Empreintes/seconde (log)")
        fig.update_xaxes(title="")
        st.markdown('<div class="panel"><div class="panel-title">Vitesse de hachage</div>'
                    '<div class="panel-subtitle">Debit par algorithme · echelle log</div>', unsafe_allow_html=True)
        st.plotly_chart(style_chart(fig, 330), use_container_width=True)
        st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('<div class="info-box">CONSTAT CLE — Les mots de passe faibles sont retrouves a '
                '100 % par dictionnaire, quel que soit l\'algorithme. La robustesse ne vient pas '
                'd\'un seul element mais de la COMBINAISON : mot de passe fort + fonction lente '
                '(bcrypt/Argon2) + sel unique.</div>', unsafe_allow_html=True)

elif page == "Jeu de donnees":
    hero("Jeu de donnees", "Exploration de la base unique de 90 comptes synthetiques et de sa "
         "composition statistique.", "BASE DE DONNEES")
    c1, c2, c3 = st.columns(3)
    with c1: metric_card("ENREGISTREMENTS", len(ds), "Comptes synthetiques")
    with c2: metric_card("LONGUEUR MOYENNE", f"{ds['length'].mean():.1f}", "Caracteres")
    with c3: metric_card("PROFILS", ds["profile"].nunique(), "Niveaux de robustesse")

    st.markdown('<div class="section-heading">Enregistrements</div>', unsafe_allow_html=True)
    profs_aff = [PROFILE_DISPLAY[p] for p in PROFILE_ORDER]
    sel = st.multiselect("Filtrer par profil", profs_aff, default=profs_aff)
    filt = ds[ds["profile_aff"].isin(sel)]
    st.dataframe(filt[["user", "profile_aff", "length", "sha256_nosalt", "salt_hex"]]
                 .rename(columns={"profile_aff": "profil", "length": "longueur"}),
                 use_container_width=True, hide_index=True)
    fig = px.histogram(filt, x="length", color="profile_aff", color_discrete_map=COLORS,
                       barmode="group", title="Distribution des longueurs de mot de passe",
                       labels={"length": "Longueur", "profile_aff": "Profil"})
    st.plotly_chart(style_chart(fig), use_container_width=True)
    st.markdown('<div class="info-box">Les mots de passe en clair figurent dans dataset.csv '
                '(donnees de laboratoire). Les profils forts font 12 caracteres aleatoires, '
                'hors de portee du dictionnaire.</div>', unsafe_allow_html=True)

elif page == "Attaque dictionnaire":
    hero("Attaque par dictionnaire", "Recuperation de mots de passe par dictionnaire + regles de "
         "mutation, contre les 4 types d'empreintes.", "SIMULATION D'ATTAQUE")
    sha = dic[dic["hash_type"] == "sha256_nosalt"]
    recovered = int(sha["cracked_bool"].sum())
    total = len(sha)
    c1, c2, c3 = st.columns(3)
    with c1: metric_card("RECUPERES (SHA)", f"{recovered}/{total}", "Comptes casses")
    with c2: metric_card("TAUX GLOBAL", f"{100*recovered/total:.0f}%", "SHA-256 sans sel")
    with c3: metric_card("PROFIL FORT", "0%", "Aucun fort casse")

    rates = (dic.groupby(["profile", "hash_type"])["cracked_bool"].mean().mul(100)
             .reset_index())
    rates["profil"] = rates["profile"].map(PROFILE_DISPLAY)
    rates["algo"] = rates["hash_type"].map(ALGO_LABELS)
    fig = px.bar(rates, x="profil", y="cracked_bool", color="hash_type", barmode="group",
                 category_orders={"profil": [PROFILE_DISPLAY[p] for p in PROFILE_ORDER]},
                 color_discrete_map=ALGO_COLORS,
                 labels={"cracked_bool": "Taux de recuperation (%)", "profil": "Profil", "hash_type": "Algorithme"},
                 title="Taux de recuperation par profil et algorithme")
    fig.update_yaxes(range=[0, 108])
    for t in fig.data:
        t.name = ALGO_LABELS.get(t.name, t.name)
    st.plotly_chart(style_chart(fig), use_container_width=True)

    st.markdown('<div class="section-heading">Detail par compte</div>', unsafe_allow_html=True)
    pf = st.multiselect("Filtrer par profil", PROFILE_ORDER, default=PROFILE_ORDER, key="dic")
    show = dic[dic["profile"].isin(pf)]
    st.dataframe(show[["user", "profile", "algo_label", "cracked", "password_found",
                       "attempts", "time_s", "attempts_per_sec"]]
                 .rename(columns={"algo_label": "algorithme"}),
                 use_container_width=True, hide_index=True)
    st.markdown('<div class="info-box">INTERPRETATION — Le dictionnaire retrouve les mots de passe '
                'faibles (presents dans la liste), meme sous bcrypt ou Argon2 : une fonction lente '
                'ne sauve PAS un mot de passe devinable. Les profils moyen et fort resistent a '
                'cette attaque. Le sel ne change pas le taux de recuperation ici (il empeche la '
                'reutilisation de tables, pas le test de candidats).</div>', unsafe_allow_html=True)

elif page == "Brute force":
    hero("Recherche exhaustive (brute force)", "Mesure de l'explosion combinatoire : temps estime "
         "pour casser un mot de passe SHA-256 selon sa longueur et son alphabet.", "FORCE BRUTE")
    sha = bf[bf["hash_type"] == "sha256_nosalt"].copy()
    c1, c2, c3 = st.columns(3)
    with c1: metric_card("VITESSE SHA-256", f"{sha['attempts_per_sec'].max()/1e6:.1f}M/s", "Essais par seconde")
    d8 = sha[(sha.charset == "chiffres") & (sha.length == 8)]
    with c2:
        est8 = fmt_duration(d8["est_full_crack_s"].iloc[0]) if not d8.empty else "—"
        metric_card("8 CHIFFRES", est8, "Temps estime complet")
    a10 = sha[(sha.charset == "alphanum+symboles") & (sha.length == 10)]
    with c3:
        est10 = fmt_duration(a10["est_full_crack_s"].iloc[0]) if not a10.empty else "—"
        metric_card("10 CAR. + SYMBOLES", est10, "Temps estime complet")

    sha["temps_estime"] = sha["est_full_crack_s"].apply(fmt_duration)
    fig = px.line(sha.sort_values("length"), x="length", y="est_full_crack_s", color="charset",
                  markers=True, log_y=True, color_discrete_map={"chiffres": "#fb7185", "minuscules": "#38bdf8"},
                  labels={"length": "Longueur", "est_full_crack_s": "Temps estime (s, log)", "charset": "Alphabet"},
                  title="Temps estime pour casser tout l'espace (SHA-256)")
    st.plotly_chart(style_chart(fig), use_container_width=True)

    st.markdown('<div class="section-heading">Resultats detailles</div>', unsafe_allow_html=True)
    disp = bf.copy()
    disp["algorithme"] = disp["hash_type"].map(ALGO_LABELS)
    disp["temps_complet_estime"] = disp["est_full_crack_s"].apply(fmt_duration)
    st.dataframe(disp[["algorithme", "charset", "length", "space_size", "cracked",
                       "attempts", "time_s", "attempts_per_sec", "coverage_percent", "temps_complet_estime"]],
                 use_container_width=True, hide_index=True)
    st.markdown('<div class="info-box">LECON — Chaque caractere ajoute multiplie l\'espace par la '
                'taille de l\'alphabet. En SHA-256, 8 chiffres tombent en moins d\'une minute, mais '
                'bcrypt/Argon2 (en bas du tableau) ne couvrent qu\'une fraction de l\'espace dans le '
                'meme budget de temps : leur lenteur rend le brute force impraticable.</div>',
                unsafe_allow_html=True)

elif page == "Benchmark algorithmes":
    hero("Benchmark des algorithmes", "Cout de creation et de verification de SHA-256, SHA-256 sale, "
         "bcrypt et Argon2id.", "PERFORMANCE")
    st.dataframe(bench, use_container_width=True, hide_index=True)
    t1, t2, t3 = st.tabs(["Temps de creation", "Temps de verification", "Debit"])
    with t1:
        fig = px.bar(bench, x="algorithm", y="avg_creation_ms", color="algorithm", log_y=True,
                     title="Temps moyen de creation (ms, log)")
        fig.update_layout(showlegend=False)
        st.plotly_chart(style_chart(fig), use_container_width=True)
    with t2:
        fig = px.bar(bench, x="algorithm", y="avg_verification_ms", color="algorithm", log_y=True,
                     title="Temps moyen de verification (ms, log)")
        fig.update_layout(showlegend=False)
        st.plotly_chart(style_chart(fig), use_container_width=True)
    with t3:
        fig = px.bar(bench, x="algorithm", y="hashes_per_second", color="algorithm", log_y=True,
                     title="Empreintes par seconde (log)")
        fig.update_layout(showlegend=False)
        st.plotly_chart(style_chart(fig), use_container_width=True)
    st.markdown('<div class="info-box">SHA-256 est une fonction de hachage generaliste, tres rapide : '
                'c\'est justement ce qui la rend dangereuse pour stocker des mots de passe. bcrypt et '
                'Argon2id sont lents PAR CONSTRUCTION, ce qui renchérit chaque essai d\'un attaquant.</div>',
                unsafe_allow_html=True)

elif page == "Impact du sel":
    hero("Impact du sel", "Demonstration experimentale : ce que le sel change vraiment face aux "
         "tables precalculees.", "ANALYSE DU SEL")
    salt = D["salt"]
    if salt is None:
        st.warning("Lance `python src/salt_analysis.py` pour generer cette analyse.")
    else:
        sc2 = salt[salt["scenario"].str.startswith("2.")].iloc[0]
        sc4 = salt[salt["scenario"].str.startswith("4.")].iloc[0]
        n_comptes = int(sc2["comptes_testes"])
        c1, c2, c3 = st.columns(3)
        with c1: metric_card("SANS SEL (TABLE)", f"{int(sc2['comptes_casses'])}/{n_comptes}", "0 hachage additionnel")
        with c2: metric_card("TABLE SUR SALE", f"0/{n_comptes}", "Table precalculee inutile")
        with c3: metric_card("COUT AVEC SEL", f"{int(sc4['hachages_calcules']):,}", f"Hachages (~x{n_comptes} theorique)")

        fig = px.bar(salt, x="scenario", y="hachages_calcules", log_y=True,
                     color="scenario", color_discrete_sequence=["#fbbf24", "#34d399", "#38bdf8", "#fb7185"],
                     labels={"hachages_calcules": "Hachages calcules (log)", "scenario": ""},
                     title="Cout en hachages selon le scenario d'attaque")
        fig.update_layout(showlegend=False)
        st.plotly_chart(style_chart(fig, 400), use_container_width=True)
        st.dataframe(salt[["scenario", "cible", "comptes_casses", "hachages_calcules",
                           "recherches_table", "commentaire"]],
                     use_container_width=True, hide_index=True)
        st.markdown('<div class="info-box">CONCLUSION — Le sel ne protege PAS un mot de passe faible '
                    'pris isolement (scenario 4 : les 20 faibles tombent quand meme). Mais il annule '
                    'les tables precalculees (scenario 3 : 0 correspondance) et multiplie le cout par '
                    'le nombre de sels distincts (x90 en theorie, x82 mesure car la recherche s\'arrete '
                    'des qu\'un mot est trouve) : aucune reutilisation du travail d\'un compte a l\'autre.</div>',
                    unsafe_allow_html=True)

elif page == "Challenge final":
    hero("Challenge final", "Cassage d'un jeu d'empreintes INEDIT (jeu de substitution simulant celui "
         "de l'enseignant). L'attaquant ne connait que les empreintes.", "CHALLENGE")
    chal = D["challenge"]
    if chal is None:
        st.warning("Lance `python src/make_challenge.py` puis `python src/challenge.py`.")
    else:
        chal = chal.copy()
        chal["cracked_bool"] = chal["cracked"].astype(str).isin(["True", "true"])
        n_crack = int(chal["cracked_bool"].sum())
        c1, c2, c3 = st.columns(3)
        with c1: metric_card("EMPREINTES", len(chal), "Jeu inedit (substitution)")
        with c2: metric_card("CASSEES", f"{n_crack}/{len(chal)}", f"{100*n_crack/len(chal):.0f}%")
        with c3: metric_card("RESISTANTES", len(chal) - n_crack, "Mots de passe forts (+ Argon2id)")

        by = chal.groupby("hash_type")["cracked_bool"].agg(["sum", "count"]).reset_index()
        by["resistantes"] = by["count"] - by["sum"]
        by["algo"] = by["hash_type"].map(ALGO_LABELS)
        fig = go.Figure()
        fig.add_bar(x=by["algo"], y=by["sum"], name="Cassees", marker_color="#fb7185")
        fig.add_bar(x=by["algo"], y=by["resistantes"], name="Resistantes", marker_color="#38bdf8")
        fig.update_layout(barmode="stack", title="Empreintes cassees vs resistantes par type")
        st.plotly_chart(style_chart(fig), use_container_width=True)

        st.markdown('<div class="section-heading">Resultats du challenge</div>', unsafe_allow_html=True)
        disp = chal.copy()
        disp["algorithme"] = disp["hash_type"].map(ALGO_LABELS)
        st.dataframe(disp[["challenge_id", "algorithme", "cracked", "password_found",
                           "method", "attempts", "time_s", "correct"]],
                     use_container_width=True, hide_index=True)
        st.markdown('<div class="info-box">Le jeu de challenge est un jeu de SUBSTITUTION, documente '
                    'comme tel (empreintes inedites simulant celles de l\'enseignant). Les mots '
                    'de passe communs, les codes PIN et quelques mots+chiffres tombent, y compris '
                    'sous bcrypt (dragon, Maroc2024) : une fonction lente retarde mais ne sauve pas '
                    'un mot de passe devinable. Seuls les mots de passe FORTS aleatoires resistent, '
                    'quel que soit l\'algorithme.</div>', unsafe_allow_html=True)

elif page == "Recommandations":
    hero("Recommandations de securite", "Conseils derives automatiquement des resultats "
         "experimentaux du labo.", "RECOMMANDATIONS")
    reco = D["reco"]
    if reco is None:
        st.warning("Lance `python src/recommendations.py`.")
    else:
        facts = reco.get("facts", {})
        c1, c2, c3 = st.columns(3)
        with c1: metric_card("RALENTISSEMENT ARGON2", f"x{facts.get('argon2_slowdown','—')}", "vs SHA-256 par essai")
        with c2: metric_card("MULTIPLICATEUR SEL", f"x{facts.get('salt_multiplier','—')}", "Cout d'attaque")
        with c3:
            rec = facts.get("recovery_by_profile", {})
            metric_card("FAIBLES / FORTS", f"{rec.get('faible','—')}% / {rec.get('fort','—')}%", "Taux dictionnaire")
        for i, r in enumerate(reco.get("recommendations", []), start=1):
            st.markdown(f'<div class="reco-box"><b>{i}. {r["titre"]}</b><br>{r["detail"]}'
                        f'<br><span style="color:#7dd3fc;font-size:11px">Fondement : {r["fondement"]}</span></div>',
                        unsafe_allow_html=True)

elif page == "Attaques avancees":
    hero("Attaques avancees", "Apport des regles de mutation (type Hashcat), de l'attaque hybride "
         "mot+masque et de la combinaison de mots, par rapport au dictionnaire brut.", "NOUVELLES ATTAQUES")
    att = D["attacks"]
    if att is None:
        st.warning("Lance `python src/cracker.py` pour generer cette analyse.")
    else:
        order = ["Dictionnaire", "Regles (type Hashcat)", "Hybride (mot + 2 chiffres)",
                 "Combinaison (4 mots)"]
        var = att[(att["attack"].str.startswith("Regles")) & (att["profile"] == "variante")]
        moy = att[(att["attack"].str.startswith("Hybride")) & (att["profile"] == "moyen")]
        com = att[(att["attack"].str.startswith("Combinaison")) & (att["profile"] == "passphrase")]
        c1, c2, c3 = st.columns(3)
        with c1: metric_card("REGLES SUR VARIANTES", f"{var['taux_percent'].iloc[0]:.0f}%" if not var.empty else "—",
                             "Variantes leet (p@ssw0rd)")
        with c2: metric_card("HYBRIDE SUR MOYENS", f"{moy['taux_percent'].iloc[0]:.0f}%" if not moy.empty else "—",
                             "Mot + 2 chiffres")
        with c3: metric_card("COMBINAISON SUR PASSPHRASES", f"{com['taux_percent'].iloc[0]:.0f}%" if not com.empty else "—",
                             "4 mots d'une petite liste connue")
        att2 = att.copy()
        att2["profil"] = att2["profile"].map(PROFILE_DISPLAY)
        fig = px.bar(att2, x="profil", y="taux_percent", color="attack", barmode="group",
                     category_orders={"profil": [PROFILE_DISPLAY[p] for p in PROFILE_ORDER],
                                      "attack": order},
                     color_discrete_sequence=["#1F3864", "#2E8B8B", "#fb7185", "#a78bfa"],
                     labels={"taux_percent": "Taux de recuperation (%)", "profil": "Profil", "attack": "Attaque"},
                     title="Taux de recuperation par attaque et par profil (SHA-256 sans sel)")
        fig.update_yaxes(range=[0, 108])
        st.plotly_chart(style_chart(fig, 420), use_container_width=True)
        st.dataframe(att[["attack", "profile", "comptes", "casses", "taux_percent", "n_candidats"]],
                     use_container_width=True, hide_index=True)
        st.markdown('<div class="info-box">LECON — Le dictionnaire brut ne retrouve que les mots de passe '
                    'exacts. Les REGLES de mutation (capitalisation, substitutions leet a->@ / o->0, annees '
                    '1990-2026 en suffixe) cassent les variantes de type p@ssw0rd que le dictionnaire manque. '
                    'L\'attaque HYBRIDE (mot + 2 chiffres) retrouve une partie des mots de passe "moyens". '
                    'Enfin, l\'attaque par COMBINAISON de 4 mots casse les phrases de passe batiES sur une '
                    'petite liste connue (25 mots) : une phrase n\'est solide que si ses mots sont tires AU '
                    'HASARD dans une GRANDE liste (type Diceware). Seuls les mots de passe forts aleatoires '
                    'resistent a toutes ces attaques.</div>',
                    unsafe_allow_html=True)

elif page == "Temps de cassage estime":
    hero("Temps de cassage estime", "Estimation du temps d'une attaque par force brute hors ligne, "
         "selon l'algorithme, la longueur et le jeu de caracteres.", "SIMULATEUR")
    import itertools as _it
    CHARSETS = {"Chiffres (10)": 10, "Minuscules (26)": 26,
                "Alphanumerique (62)": 62, "Alphanum + symboles (~94)": 94}
    hps = {r["algorithm"]: float(r["hashes_per_second"]) for _, r in bench.iterrows()}
    colA, colB = st.columns(2)
    with colA:
        cs_label = st.selectbox("Jeu de caracteres", list(CHARSETS.keys()), index=2)
    with colB:
        algos_sel = st.multiselect("Algorithmes", list(hps.keys()),
                                   default=[a for a in ["MD5", "SHA-256", "bcrypt", "Argon2id"] if a in hps])
    alpha = CHARSETS[cs_label]
    lengths = list(range(6, 17))
    rows = []
    for a in algos_sel:
        rate = hps.get(a, 1e6)
        for L in lengths:
            space = alpha ** L
            rows.append({"Algorithme": a, "Longueur": L,
                         "temps_s": (space / 2) / rate})
    tc = pd.DataFrame(rows)
    if not tc.empty:
        tc["temps_lisible"] = tc["temps_s"].apply(fmt_duration)
        fig = px.line(tc, x="Longueur", y="temps_s", color="Algorithme", markers=True, log_y=True,
                      labels={"temps_s": "Temps de cassage estime (s, log)"},
                      title=f"Temps de cassage estime — {cs_label}")
        for sec, lbl in [(3600, "1 heure"), (31557600, "1 an"), (31557600*1e6, "1 million d'annees")]:
            fig.add_hline(y=sec, line_dash="dash", line_color="#8ea1bb",
                          annotation_text=lbl, annotation_font_size=10)
        st.plotly_chart(style_chart(fig, 430), use_container_width=True)
        pivot = tc.pivot(index="Algorithme", columns="Longueur", values="temps_lisible")
        st.markdown('<div class="section-heading">Table (temps lisible)</div>', unsafe_allow_html=True)
        st.dataframe(pivot, use_container_width=True)
    st.markdown('<div class="info-box">Hypothese — attaque hors ligne, cout moyen = moitie de l\'espace / '
                'debit reel mesure (benchmark). Un attaquant reel sur GPU est bien plus rapide sur les '
                'fonctions rapides (MD5/SHA) ; les KDF memory-hard (scrypt/Argon2id) resistent mieux au GPU '
                'grace a leur usage de la memoire (bcrypt et PBKDF2 ralentissent surtout par le temps). '
                'La longueur reste le levier le plus efficace : chaque caractere multiplie l\'espace.</div>',
                unsafe_allow_html=True)

elif page == "Protections":
    hero("Protections complementaires", "Au-dela du choix d'algorithme et du sel : poivre (pepper), "
         "rate-limiting et score de robustesse zxcvbn.", "DEFENSE EN PROFONDEUR")
    pep, rate, zx = D["pepper"], D["rate"], D["zxcvbn"]
    t1, t2, t3 = st.tabs(["Sel vs poivre", "Rate-limiting", "Score zxcvbn"])
    with t1:
        if pep is None:
            st.warning("Lance `python src/protection.py`.")
        else:
            pep2 = pep.copy()
            pep2["label"] = ["A. Sel seul", "B. Sel+poivre (inconnu)", "C. Sel+poivre (fuite)"][:len(pep2)]
            fig = px.bar(pep2, x="label", y="casses", color="label",
                         color_discrete_sequence=["#fb7185", "#34d399", "#fb7185"],
                         labels={"casses": "Comptes faibles casses", "label": ""},
                         title="Sel vs poivre : comptes faibles casses selon le scenario")
            fig.update_layout(showlegend=False)
            st.plotly_chart(style_chart(fig), use_container_width=True)
            st.dataframe(pep[["scenario", "poivre_connu", "casses", "commentaire"]],
                         use_container_width=True, hide_index=True)
            st.markdown('<div class="info-box">Le poivre est une cle SECRETE stockee separement de la base. '
                        'Si seule la base fuit (sans le poivre), meme les mots de passe faibles resistent '
                        '(scenario B). Mais si la cle fuit aussi (scenario C), la protection disparait : le '
                        'poivre est une defense EN PROFONDEUR, pas un substitut au bon algorithme.</div>',
                        unsafe_allow_html=True)
    with t2:
        if rate is None:
            st.warning("Lance `python src/protection.py`.")
        else:
            fig = px.bar(rate, x="scenario", y="temps_total_s", color="scenario", log_y=True,
                         color_discrete_sequence=["#fb7185", "#fbbf24", "#38bdf8", "#34d399"],
                         labels={"temps_total_s": "Temps pour parcourir le dictionnaire (s, log)", "scenario": ""},
                         title="Effet du rate-limiting (attaque en ligne)")
            fig.update_layout(showlegend=False)
            st.plotly_chart(style_chart(fig, 400), use_container_width=True)
            st.dataframe(rate[["scenario", "candidats", "temps_lisible"]],
                         use_container_width=True, hide_index=True)
            st.markdown('<div class="info-box">Hors ligne, le dictionnaire est parcouru en quelques '
                        'millisecondes. En ligne, un rate-limiting (5 essais / 15 min) etire ce meme travail '
                        'sur plusieurs jours : le rate-limiting ne protege pas la base volee, mais il casse '
                        'l\'attaque en ligne.</div>', unsafe_allow_html=True)
    with t3:
        if zx is None:
            st.warning("Lance `python src/protection.py`.")
        else:
            zx2 = zx.copy()
            zx2["profil"] = zx2["profile"].map(PROFILE_DISPLAY)
            means = zx2.groupby("profil")["zxcvbn_score"].mean().reindex(
                [PROFILE_DISPLAY[p] for p in PROFILE_ORDER])
            fig = px.bar(x=means.index, y=means.values,
                         color=means.index, color_discrete_map=COLORS,
                         labels={"x": "Profil", "y": "Score zxcvbn moyen (0-4)"},
                         title="Score de robustesse zxcvbn par profil")
            fig.update_layout(showlegend=False); fig.update_yaxes(range=[0, 4.3])
            st.plotly_chart(style_chart(fig), use_container_width=True)
            st.dataframe(zx[["user", "profile", "longueur", "zxcvbn_score", "guesses_log10",
                             "temps_sha256", "temps_argon2id", "casse_reellement"]],
                         use_container_width=True, hide_index=True, height=300)
            st.markdown('<div class="info-box">Le score zxcvbn (0-4) estime la force d\'un mot de passe en '
                        'simulant les attaques reelles. Les PASSPHRASES obtiennent le meilleur score grace a '
                        'leur longueur, alors que les VARIANTES leet (p@ssw0rd) restent faibles : remplacer '
                        'o par 0 n\'ajoute pas d\'entropie. Attention : zxcvbn ne connait pas notre petite '
                        'liste de 25 mots, donc il surestime nos passphrases, que l\'attaque par combinaison '
                        'casse (voir Attaques avancees). La colonne "casse_reellement" ne tient compte que du '
                        'dictionnaire de base.</div>', unsafe_allow_html=True)

elif page == "A propos":
    hero("A propos du projet", "Projet academique de cryptanalyse des mots de passe et de comparaison "
         "des protections de stockage.", "INFORMATIONS")
    st.markdown("""<div class="panel"><div class="panel-title">Objectifs</div><br>
    <p>01 — Base fictive unique de 90 comptes (20 faibles / 20 moyens / 20 forts / 15 passphrases / 15 variantes leet).</p>
    <p>02 — Attaque par dictionnaire et recherche exhaustive (plusieurs longueurs).</p>
    <p>03 — Impact du sel sur les tables precalculees.</p>
    <p>04 — Comparaison SHA-256, bcrypt et Argon2id (cout par essai).</p>
    <p>05 — Challenge final sur un jeu d'empreintes inedit.</p>
    <p>06 — Recommandations de securite derivees des resultats.</p>
    </div>""", unsafe_allow_html=True)
    st.markdown('<div class="info-box">PORTEE — Toutes les experiences sont faites sur des donnees '
                'synthetiques de laboratoire. Les resultats sont pedagogiques et ne representent pas '
                'une attaque contre de vrais comptes. Parametres bcrypt/Argon2 reduits (labo portable), '
                'documentes dans src/hashing.py.</div>', unsafe_allow_html=True)

st.markdown("""<div class="footer">◈ CYBERLAB — CRYPTANALYSE DES MOTS DE PASSE<br>
Projet academique · Sujet 5 · Donnees synthetiques · 2026</div>""", unsafe_allow_html=True)
