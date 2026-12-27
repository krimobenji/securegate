# SecureGate

Chaîne DevSecOps à contrôle bloquant, du poste du développeur jusqu'à la fusion.

**Équipe :** BENJELLOUN Abdelkrim, CHOUIEKH Ahmed Mouataz
**Encadrant :** Abdellah OUAGUID

## Objectif

Dans une petite équipe qui livre souvent de nouvelles versions, des défauts élémentaires (une fonction
cassée, un mot de passe écrit dans le code, une requête SQL non protégée) passent en production alors
qu'un simple contrôle avant la livraison les aurait arrêtés.

SecureGate est une chaîne DevSecOps : avant chaque livraison, elle exécute automatiquement
des tests fonctionnels et des contrôles de sécurité ciblés. Si l'un d'eux échoue, la chaîne s'arrête,
explique clairement la cause (fichier, ligne, règle, correctif) et renvoie un code d'erreur : la
livraison est bloquée jusqu'à correction.

Des **hooks Git** appliquent cette chaîne automatiquement : un commit ou un push dangereux est refusé
avant même de partir. **GitHub Actions** rejoue ensuite les contrôles sur un serveur, et la branche `main` n'accepte que ce qui est vert.

## Démarrage rapide

Installation en deux étapes :

    git clone https://github.com/krimobenji/securegate.git
    cd securegate
    sh scripts/install.sh     # étape 1 : environnement, dépendances, hooks Git, diagnostic
    make pipeline             # étape 2 : lancer la chaîne de contrôles

Ensuite, chaque `git commit` et chaque `git push` est contrôlé automatiquement.
Un problème ? `make doctor` diagnostique l'environnement et indique le correctif.
Avec Docker uniquement (rien à installer d'autre) : `make docker-pipeline`.

## Prérequis

- Linux, macOS ou Windows avec WSL
- Git, Python 3.10 ou plus, Make
- Docker (facultatif : application et chaîne en conteneur)

## Commandes disponibles

| Commande | Rôle |
|---|---|
| `sh scripts/install.sh` | Installe tout : `.venv`, dépendances, hooks Git, diagnostic |
| `make doctor` | Diagnostique l'environnement (code 2 si un élément bloquant manque) |
| `make hooks` / `make unhooks` | Active / désactive les hooks Git |
| `make test` / `make coverage` | Tests / tests avec couverture (seuil bloquant à 80 %) |
| `make secrets` / `make bandit` / `make semgrep` | Un contrôle de sécurité isolé |
| `make securite` | Les trois contrôles de sécurité à la suite |
| `make pipeline` | Toute la chaîne de contrôles (options : `ARGS="--keep-going"`) |
| `make journal` | Derniers contrôles enregistrés (`ARGS="-n 50"` pour plus) |
| `make demo` | Démonstration automatique (commits et pushs refusés puis acceptés) |
| `make defects` | Liste le catalogue de défauts fictifs |
| `make defect NAME=sqli` | Injecte un défaut (`make fix NAME=sqli` le corrige) |
| `make fix-all` | Remet tout le code sain |
| `make docker-up` / `make docker-down` | Lance / arrête l'application dans Docker |
| `make docker-pipeline` | Chaîne SecureGate dans un conteneur |
| `make dashboard` / `make dashboard-demo` | Tableau de bord (vrai journal / données fictives) |
| `make simulation` | Client fictif : un chef de projet, trois développeurs, sept scènes (`ARGS="--pause"`) |
| `make live`, `make chef`, `make dev NOM=Omar` | Démo en direct : un terminal par personne, tableau de bord vide au départ |
| `make sbom` / `make supplychain` | Inventaire des dépendances / paquets suspects (Internet requis) |
| `make cli` | Installe la commande `securegate` pour les autres projets |

## Structure du dépôt

    app/            application cible (API Flask de démonstration)
    tests/          tests automatiques
    pipeline/       orchestrateur (devsecops.py), journal, commande securegate (cli.py), workflow client (ci_client.py)
    security/       détecteur de secrets, règles Semgrep, catalogue OWASP, dépendances et paquets suspects
    dashboard/      tableau de bord du chef de projet et serveur central
    scripts/        installation, diagnostic, démonstration, simulation client, SBOM, décision Trivy
    examples/       projets d'essai (sain, avec défauts, OWASP) et client fictif « suivi-colis »
    hooks/          hooks Git (pre-commit, pre-push, post-commit)
    docs/           guides, modèle de menaces, recettes et preuves
    .github/        contrôle côté serveur (GitHub Actions)
    Dockerfile, Dockerfile.securegate, docker-compose.yml

## API de l'application cible

| Route | Rôle | Codes |
|---|---|---|
| GET /health | État et version | 200 |
| POST /register | Créer un compte (mot de passe haché PBKDF2) | 201, 400, 409 |
| POST /login | Se connecter | 200, 401 |
| GET /users?name=... | Rechercher des utilisateurs | 200, 400 |

## Contrôles de sécurité

| Commande | Contrôle | Outil |
|---|---|---|
| `make secrets` | Secrets écrits en dur | Détecteur local |
| `make bandit` | Pratiques dangereuses (gravité MEDIUM et plus) | Bandit |
| `make semgrep` | Requêtes SQL construites par concaténation et règles OWASP de gravité haute | Règles Semgrep maison |
| `make owasp` | Vérifie les règles OWASP elles-mêmes (cas à signaler et cas à laisser passer) | pytest |
| `make securite` | Les trois à la suite, arrêt au premier échec | |

## Catalogue de défauts fictifs

| Défaut | Description | Détecté par |
|---|---|---|
| `sqli` | Requête SQL construite par concaténation | Bandit, Semgrep |
| `secret` | Mot de passe fictif écrit en clair | Détecteur de secrets |
| `weakhash` | Hachage faible MD5 | Bandit |
| `bug` | Erreur fonctionnelle (409 devenu 200) | pytest |

Injecter : `make defect NAME=sqli`. Corriger : `make fix NAME=sqli`. Tout remettre sain : `make fix-all`.

## Chaîne DevSecOps

Lancer toute la chaîne : `make pipeline` (ou `python3 pipeline/devsecops.py`).
La chaîne s'arrête au premier échec et la livraison est alors bloquée.

| Étape | Contrôle | Code si échec |
|---|---|---|
| 1 | Tests fonctionnels et couverture (80 % minimum) | 10 |
| 2 | Démarrage réel de l'application (/health) | 15 |
| 3 | Détection de secrets | 20 |
| 4 | Analyse Bandit | 30 |
| 5 | Règles Semgrep | 40 |

Autres codes : `2` environnement incomplet (outil manquant), `64` mauvaise utilisation de la commande.
Avec `make`, un échec s'affiche toujours `Error N` et `make` retourne 2 : le code précis est celui
du script (`python3 pipeline/devsecops.py; echo $?`).

Chaque échec indique le fichier, la ligne, la règle et le correctif.

**Ce qui est analysé.** Pour un projet client : les dossiers `sources` de `securegate.json`. Quand SecureGate se contrôle lui-même :
tout son code (`app`, `pipeline`, `security`, `dashboard`, `scripts`), y compris pour la couverture de 80 %. L'étape 3 lit en plus les
fichiers suivis par Git à la racine du projet et tous les fichiers `.env` suivis. Restent volontairement hors analyse : `tests/`
(faux secrets nécessaires aux essais) et `examples/` (défauts volontaires).

**Options** (`make pipeline ARGS="..."`) :
- `--keep-going` : continue après un échec et liste tous les problèmes (code du premier échec).
- `--stages 1,3` ou `--stages 3-5` : n'exécute que ces étapes. Un contrôle partiel n'autorise jamais la livraison.
- `--strict` : Bandit signale aussi les alertes de gravité faible.
- `--source` : origine du contrôle pour le journal (manuel, pre-commit, pre-push, docker, ci, demo).

**Traces** : chaque exécution crée `rapports/AAAA-MM-JJ_HHMMSS/` (console.log, report.json, junit.xml)
et ajoute une ligne à `rapports/historique.log`. Ce dossier n'est pas versionné.

## Hooks Git

Les hooks sont activés par `sh scripts/install.sh` (ou `make hooks`) :

| Hook | Quand | Ce qui est exécuté |
|---|---|---|
| `pre-commit` | avant chaque commit | contrôle rapide : étapes 3 à 5 (secrets, Bandit, Semgrep) |
| `pre-push` | avant chaque push | chaîne complète : étapes 1 à 5 |
| `post-commit` | après chaque commit | relie le commit à son contrôle dans le journal (ne bloque jamais) |

Si la livraison n'est pas autorisée, le commit ou le push est refusé et le message indique quoi corriger.
Désactiver : `make unhooks`. Diagnostiquer : `make doctor`.

## Journal des contrôles

Chaque contrôle (commit, push, lancement manuel) est enregistré dans `rapports/securegate.db` :
origine, projet, branche, auteur, commit, verdict, code, étape bloquante et détail des problèmes.

- `make journal` affiche les derniers événements.
- Un commit créé avec `git commit --no-verify` est enregistré en `NON_CONTROLE` : le contournement est visible.
- Le journal n'est pas versionné (dossier `rapports/`).

## Docker

- `make docker-up` : lance l'application dans un conteneur (http://127.0.0.1:5000), `make docker-down` pour l'arrêter.
- `make docker-pipeline` : lance toute la chaîne SecureGate dans un conteneur, sans rien installer (seul Docker est requis).
  Pour lire le code de retour précis (10, 20, 30...) : `docker compose run --rm securegate; echo $?`

## Tableau de bord

```bash
make dashboard        # puis ouvrir http://127.0.0.1:8080
```

Page web locale (accessible uniquement depuis cet ordinateur) qui lit le journal `rapports/securegate.db` :
chiffres clés (contrôles, acceptés, refusés, sans contrôle, taux de refus), répartition par origine
(commit, push, Docker), liste filtrable des événements avec le problème détecté (fichier, ligne, règle).
Les contrôles lancés par `make docker-pipeline` y apparaissent aussi (origine « Docker »).
API JSON : `/api/stats` et `/api/evenements`.

Pages du tableau de bord :

| Page | Contenu |
|---|---|
| Événements | liste filtrable ; un clic sur le numéro ouvre le **détail** (étapes, fichier, ligne, règle, correctif) |
| Analyse | évolution sur 14 jours, défauts les plus fréquents, étapes qui bloquent, taux de refus par développeur et par branche |
| Rapport imprimable | chiffres clés + graphiques + liste des livraisons refusées ou contournées (bouton « Imprimer / PDF ») |
| Export CSV | tous les événements (ou le filtre choisi), lisible dans Excel |

**Mode démonstration** : `make dashboard-demo` génère des données fictives dans `rapports/demo.db`
(le vrai journal n'est jamais modifié) et affiche un bandeau « données fictives ». Utile pour la soutenance.

## Mode équipe (plusieurs machines, plusieurs projets)

Un **serveur central** reçoit les résultats de tous les postes ; chaque collaborateur a son **jeton**.

```bash
export SECUREGATE_MOT_DE_PASSE='...'; make serveur      # sur le poste serveur
make jeton NOM="Sara K."                                 # un jeton par collaborateur
make connecter URL=http://<serveur>:8080                 # sur chaque poste
```

Hors ligne, les contrôles ne sont jamais bloqués : les résultats sont envoyés plus tard. La page **Machines** signale
les postes silencieux. Guide complet : `docs/guide_chef_de_projet.md`.

## Utiliser SecureGate sur un autre projet Python

```bash
make cli                  # une fois par poste : installe la commande « securegate »
cd ~/mon-projet
securegate init           # crée securegate.json, les contrôles Git et le contrôle GitHub Actions
securegate check          # premier contrôle, sans commit
```

Ensuite, chaque commit et chaque push de ce projet est contrôlé, et visible dans le tableau de bord.

`securegate init` écrit aussi `.github/workflows/securegate.yml` : GitHub rejoue les contrôles sur un serveur, avec une version de SecureGate
fixée par son numéro de commit. Une fois ce contrôle rendu obligatoire sur la branche principale, `--no-verify` ne sert plus à rien.
(`--sans-ci` pour ne pas le créer ; rien n'est créé si le dépôt est hébergé ailleurs que sur GitHub.)
Guide complet : `docs/guide_client.md`.

## Essayer SecureGate sur les projets d'exemple

Le dossier `examples/` contient deux petits projets Python à essayer avant de brancher SecureGate sur un vrai projet :

| Projet | Contenu | Résultat de `securegate check` |
|---|---|---|
| `examples/projet-sain` | tests verts, SQL paramétré, secret lu dans l'environnement | **AUTORISÉE** (code 0) |
| `examples/projet-defauts` | mot de passe en clair + injection SQL (volontaires) | **BLOQUÉE** (code 20, puis 30 après correction du secret) |

`make exemples` vérifie automatiquement ces deux comportements. Le guide pas à pas est dans `docs/guide_client.md`.

Un troisième exemple, `examples/projet-owasp`, contient **une faille par catégorie OWASP** : `securegate check --keep-going` les
classe toutes (voir la section suivante).

## Simulation : un client, un chef de projet, trois développeurs

`make simulation ARGS="--pause"` crée un projet **indépendant** (« suivi-colis », société fictive), trois postes de développeurs avec leurs
propres hooks, un serveur Git et un serveur central, puis joue sept scènes : du travail propre, une clé secrète, une injection SQL, une trace
d'erreur exposée, un bug, une bibliothèque au nom piégé, et un tricheur qui utilise `--no-verify`. Le chef de projet voit tout dans son
tableau de bord. Pour jouer les rôles à la main, avec un vrai dépôt GitHub : `docs/simulation_client.md`.

**Démo en direct** : `make live`, puis `make chef` et `make dev NOM=Omar` dans d'autres terminaux. Le tableau de bord part de zéro et se met
à jour toutes les 2 secondes, sans recharger la page. Le serveur Git local contrôle chaque push reçu (hook `pre-receive`), même envoyé avec
`--no-verify`. Déroulé complet : `docs/demo_live.md`.

## Couverture OWASP Top 10 (2025)

Chaque alerte est rangée dans une catégorie de l'OWASP Top 10 (2025) : le développeur voit *quel risque* il court, pas seulement la ligne en cause.

| Catégorie | Couverture | Comment |
|---|---|---|
| A01 Contrôle d'accès défaillant | partielle | routes sensibles sans authentification, chemin de fichier ou redirection fournis par l'utilisateur |
| A02 Mauvaise configuration | couverte | debug actif, clé secrète en dur, cookies et CORS |
| A03 Chaîne d'approvisionnement | partielle | `requirements*.txt` : versions non épinglées, sources non chiffrées, imports non déclarés, typosquatting ; en CI : CVE (Trivy), paquets malveillants (OSV), versions retirées ou trop récentes (PyPI) |
| A04 Cryptographie | couverte | hachage faible, aléatoire prévisible, chiffrement obsolète, TLS désactivé |
| A05 Injection | couverte | SQL, commandes, `eval`, HTML non échappé, donnée de la requête qui atteint une exécution |
| A06 Conception non sécurisée | documentaire | présence de `docs/modele_menaces.md` |
| A07 Authentification | partielle | mots de passe en dur, JWT non vérifié, comparaison non sûre |
| A08 Intégrité | couverte | `pickle`, `yaml.load`, code téléchargé puis exécuté |
| A09 Journalisation | partielle | secrets écrits dans les journaux, journalisation désactivée |
| A10 Conditions exceptionnelles | couverte | erreurs avalées, trace renvoyée à l'utilisateur, échec « ouvert » |

**Gravités.** Les règles de gravité *haute* bloquent la livraison (étape 5, code 40) ; celles de gravité *moyenne* s'affichent en
**avertissements** sans bloquer. Le chef de projet peut durcir ou assouplir dans `securegate.json` (`"owasp": {"niveau": "moyenne", "ignorer": [...]}`),
et un développeur peut écarter une alerte assumée avec `# nosemgrep: <règle>`. Les règles sont dans `security/semgrep/owasp/` ;
chacune a ses cas de test dans `tests/owasp_cas/`. La page **OWASP** du tableau de bord montre la couverture, ses limites et les alertes rencontrées.

## Intégration continue (GitHub Actions)

![SecureGate](https://github.com/krimobenji/securegate/actions/workflows/securegate.yml/badge.svg)

Le fichier `.github/workflows/securegate.yml` relance la **même chaîne de 5 contrôles** sur un serveur GitHub, à chaque push et
chaque pull request. Les hooks Git bloquent tôt sur le poste du développeur, mais ils se contournent avec `--no-verify` ;
le CI, lui, ne se contourne pas. Résultats : onglet **Actions** du dépôt GitHub.

- Deux versions de Python : 3.12 (celle de l'image Docker) et 3.14 (celle des postes de développement).
- Les traces de chaque exécution (`rapports/`) sont conservées 30 jours (artefact `traces-securegate-python-...`), même en cas d'échec ;
  l'origine de ces événements est « CI » dans le journal.
- Sécurité du workflow lui-même (vérifiée par `tests/test_ci.py`) : actions tierces épinglées par numéro de commit, jeton en lecture
  seule, aucune donnée externe insérée dans une commande.

**SBOM.** Chaque exécution produit aussi l'inventaire des dépendances au format CycloneDX 1.6 (artefact `sbom-cyclonedx`, conservé
90 jours) : `make sbom` donne le même fichier en local (`rapports/sbom/sbom.cdx.json`). Une dépendance sans version exacte fait échouer la
génération : on ne peut pas inventorier ce qu'on ne sait pas nommer. Ce fichier sert d'entrée à l'analyse de vulnérabilités (Trivy).

**Chaîne d'approvisionnement (job `approvisionnement`, lancé en premier).** Le job `chaine` ne démarre que si celui-ci est vert : aucun paquet
suspect n'est installé ni exécuté. Il fait, dans l'ordre :

1. le SBOM (seul le générateur de SBOM est installé) ;
2. **Trivy** lit le SBOM et cherche les vulnérabilités connues de chaque bibliothèque et de sa version exacte ;
3. `scripts/supplychain.py` contrôle chaque bibliothèque : avis **OSV** (dont les paquets *malveillants*, avis `MAL-`), version **retirée**
   ou inexistante sur PyPI, version publiée il y a **moins de 7 jours**, nom **à une lettre d'un paquet très connu** (typosquatting),
   bibliothèque **importée dans le code mais déclarée nulle part** (confusion de dépendances) ;
4. la décision sur Trivy (`scripts/trivy_rapport.py`) : **CRITICAL ou HIGH bloquent**, MEDIUM/LOW/UNKNOWN s'affichent en avertissements
   dans le résumé du run et en annotations. Un rapport manquant ou illisible bloque aussi ;
5. seulement ensuite, l'image Docker est construite (avec `apt-get upgrade` pour appliquer les correctifs Debian) puis analysée.
   Règle de l'image : une CRITICAL/HIGH **qui a un correctif** bloque (il suffit de reconstruire l'image) ; une CRITICAL/HIGH
   **sans correctif publié** ne bloque pas mais apparaît dans un avertissement séparé « à surveiller », avec son tableau complet.
   Elle bloquera d'elle-même dès que Debian publiera le correctif. Les dépendances Python, elles, restent en règle stricte.

Exceptions : `.trivyignore.yaml` (une vulnérabilité, une justification écrite, une date d'expiration : passé cette date, elle bloque de nouveau).
Un paquet légitime au nom proche d'un paquet connu s'autorise dans `securegate.json` : `{"supplychain": {"autorises": ["pyaml"]}}`.
Les contrôles hors ligne (imports non déclarés, typosquatting) font aussi partie de la chaîne locale (catégorie OWASP A03) ;
`make supplychain` lance la version complète depuis un poste. L'action Trivy est épinglée à la **v0.35.0** : le 19 mars 2026,
76 des 77 versions de cette action ont été remplacées par un voleur de secrets ; seule celle-ci est restée saine
(avis officiel GHSA-69fq-xp46-6x23).

Pour mettre à jour une action épinglée : `git ls-remote https://github.com/actions/checkout "refs/tags/vX.Y.Z"` donne le numéro de commit à
copier dans le workflow (avec la version en commentaire).

## Limites connues

- Les hooks sont locaux : `git commit --no-verify` les contourne (visible dans le journal), et un
  `git push --no-verify` n'est pas détectable en local. Le contrôle côté serveur (GitHub Actions) rejoue les contrôles, et la protection de `main` (règle `protection-main`) interdit la fusion tant qu'ils ne sont pas verts. Chez un client, cette règle est à activer à la main.
- Les hooks ne sont pas copiés par `git clone` : chaque développeur lance `sh scripts/install.sh`.
- Le contrôle du commit analyse le dossier de travail, pas uniquement les fichiers de l'index.
- Les analyses Bandit et les règles Semgrep couvrent le Python.
- Les contrôles qui interrogent Internet (Trivy, OSV, PyPI) ne tournent qu'en CI : les hooks Git restent utilisables hors ligne. Ils ne voient pas
  une faille que personne n'a encore publiée, ni une dépendance indirecte absente de `requirements.txt`.
- OWASP : l'analyse statique ne détecte pas tout (contrôle d'accès par objet, solidité d'une conception, alertes en production). La page OWASP du tableau de bord dit, catégorie par catégorie, ce qui n'est pas vu.
- Chez un client, le code placé hors des `sources` (autres dossiers) n'est pas analysé : ajoutez ces dossiers à `securegate.json`.
- Un commentaire `# nosecret` écarte aussi les alertes Bandit de la même ligne (Bandit y lit « nosec ») : à réserver aux faux positifs vérifiés.
- Semgrep ignore par défaut les dossiers nommés `tests` : les règles s'appliquent au code des `sources`, pas aux tests.

## Recettes

- Sprint 4 (chaîne, RT-01 à RT-03) : `docs/recette_sprint4.md`
- Sprint 5 (hooks, installation, démonstration, Docker, RT-04 à RT-08) : `docs/recette_sprint5.md`
- Phase C (couverture OWASP Top 10, RT-09 à RT-14) : `docs/recette_owasp.md`
- Sprint 6 (GitHub Actions, SBOM, Trivy, protection de `main`, RT-15 à RT-23) : `docs/recette_sprint6.md`
- Sprint 7 (contrôle complet, workflow client, simulation, démo en direct, RT-24 à RT-29) : `docs/recette_sprint7.md`

## État d'avancement

- [x] Sprint 1 : socle (application /health, tests, Makefile)
- [x] Sprint 2 : application complète
- [x] Sprint 3 : contrôles de sécurité
- [x] Sprint 4 : orchestrateur et blocage (chaîne en 5 étapes, messages clairs, traces, options)
- [x] Sprint 5 : lancement en deux étapes, hooks Git, diagnostic, démonstration, Docker Compose et recette
- [x] Phases A et B : journal, tableau de bord, serveur central multi-postes, `securegate init`, projets d'exemple
- [x] Phase C : couverture OWASP Top 10 (2025)
- [x] Sprint 6 : GitHub Actions, SBOM, Trivy et chaîne d'approvisionnement, protection de `main`
- [x] Sprint 7 : SecureGate se contrôle en entier, workflow GitHub pour les clients, simulation d'un client
- [ ] Rapport final et soutenance

Versions publiées : `v0.1-sprint1`, `v0.2-sprint2`, `v0.3-sprint3`, `v0.4-sprint4`, `v0.5-sprint5`, `v0.6-dashboard`, `v0.7-owasp`,
`v0.8-sprint6`, `v0.9-sprint7`.
