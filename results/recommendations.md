# Recommandations de securite (derivees des resultats)

Ces recommandations sont construites automatiquement a partir des mesures experimentales du labo. Les chiffres proviennent des fichiers de resultats CSV.

## 1. Ne jamais stocker un mot de passe avec une fonction rapide

SHA-256 permet ~2,540,435 empreintes/seconde, soit un cout de cassage derisoire. bcrypt est ~36480x plus lent et Argon2id ~18462x plus lent par essai. Utiliser Argon2id (ou bcrypt/scrypt a defaut) comme fonction de derivation dediee, jamais SHA-256/MD5 seuls.

*Fondement : benchmark_results.csv*

## 2. Saler chaque mot de passe avec un sel unique et aleatoire

Le sel n'empeche pas de tester un candidat, mais il annule les tables precalculees et multiplie le cout d'attaque par le nombre de sels distincts (x90 dans ce labo). Un sel unique par utilisateur empeche aussi de voir que deux comptes partagent le meme mot de passe.

*Fondement : salt_analysis.csv*

## 3. Interdire les mots de passe courants (listes de blocage)

Les mots de passe faibles sont recuperes a 100.0% par simple dictionnaire, contre 0.0% pour les mots de passe forts. Comparer tout nouveau mot de passe a une liste de blocage (top mots de passe fuites) avant de l'accepter.

*Fondement : dictionary_results.csv*

## 4. Exiger de la longueur et de l'entropie, pas seulement de la complexite

Chaque caractere supplementaire multiplie l'espace de recherche par la taille de l'alphabet. En SHA-256, casser un code purement numerique passe d'environ 4.6 ms (4 chiffres) a 449.0 ms (6 chiffres) puis 46.1 s (8 chiffres). Imposer >= 12 caracteres melanges, ou mieux, des phrases de passe.

*Fondement : bruteforce_results.csv*

## 5. Se mefier des substitutions previsibles (leet) et des annees

Les variantes de type p@ssw0rd resistent au dictionnaire brut (0% casses) mais tombent des qu'on ajoute des regles type Hashcat (capitalisation, leet, annees 1990-2026) : 53% casses. De meme, l'attaque hybride mot+2 chiffres retrouve 40% des mots de passe moyens. Remplacer o par 0 ou ajouter 2024 n'ajoute PAS d'entropie reelle.

*Fondement : attacks_results.csv*

## 6. Regler le parametre de cout (et le reviser avec le materiel)

Augmenter le cout ralentit l'attaquant de facon reglable : bcrypt passe de 14 ms (rounds=8) a 229 ms (rounds=12) par empreinte, soit un cout d'attaque multiplie d'autant. Choisir le cout le plus eleve supportable (~250 ms par connexion est un bon ordre de grandeur), et le reviser dans le temps.

*Fondement : cost_variation.csv*

## 7. Bannir les empreintes rapides heritees (MD5, SHA-1, NTLM)

MD5, SHA-1, NTLM et SHA-512 sont des fonctions generalistes extremement rapides (SHA-1 mesure a ~2,584,573 empreintes/s dans ce labo), sans cout de derivation ni sel integre. Elles n'ont rien a faire dans le stockage des mots de passe : elles servent ici de repoussoirs pour chiffrer l'ecart avec les KDF.

*Fondement : benchmark_results.csv*

## 8. Ajouter des defenses hors-hachage (rate-limiting, MFA, poivre)

Le hachage protege la base volee, pas le service en ligne. Un rate-limiting (5 essais / 15 min) transforme un dictionnaire parcouru en 1.6 ms hors ligne en 3.4 jours en ligne. Ajouter un poivre (pepper) secret stocke separement : dans ce labo, une fuite de la base SANS le poivre ne casse plus aucun mot de passe faible (0/20). Completer par MFA et detection des fuites.

*Fondement : rate_limit_analysis.csv, pepper_analysis.csv*

## 9. Mesurer la force a l'inscription avec un estimateur (zxcvbn)

Le score zxcvbn (0-4) separe nettement les profils : faible 0.3, moyen 1.9, variante leet 1.3, fort 4.0, passphrase 4.0. Les phrases de passe obtiennent le meilleur score grace a leur longueur, MAIS une phrase batie sur une petite liste connue reste vulnerable : l'attaque par combinaison de 4 mots en casse 100% dans ce labo. Une phrase n'est solide que si ses mots sont tires AU HASARD dans une GRANDE liste (Diceware). Refuser tout mot de passe en dessous d'un score 3 et afficher le temps de cassage estime a l'utilisateur.

*Fondement : zxcvbn_scores.csv*

## 10. Lecon du challenge final

Sur le jeu inedit, 11/15 empreintes ont ete cassees : exclusivement des mots de passe communs, des codes PIN et quelques mots+chiffres, y compris sous bcrypt (ex. dragon, Maroc2024) : une fonction lente retarde mais ne sauve pas un mot de passe devinable. Seuls les mots de passe forts (aleatoires, >=11 caracteres) ont resiste, quel que soit l'algorithme. La robustesse vient de la COMBINAISON mot de passe fort + fonction lente + sel.

*Fondement : challenge_results.csv*

