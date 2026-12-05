# securegate
Mini-chaîne DevSecOps locale avec contrôle bloquant
# SecureGate

Mini-chaîne DevSecOps locale avec contrôle bloquant 

**Équipe :** BENJELLOUN Abdelkrim, CHOUIEKH Ahmed Mouataz  
**Encadrant :** Abdellah OUAGUID

## Objectif
Dans une petite équipe qui livre souvent de nouvelles versions, des défauts élémentaires (une fonction
cassée, un mot de passe écrit dans le code, une requête SQL non protégée) passent en production alors
qu'un simple contrôle avant la livraison les aurait arrêtés.

SecureGate est une mini-chaîne DevSecOps locale : avant chaque livraison, elle exécute automatiquement
des tests fonctionnels et des contrôles de sécurité ciblés. Si l'un d'eux échoue, la chaîne s'arrête,
explique clairement la cause (fichier, ligne, règle, correctif) et renvoie un code d'erreur : la
livraison est bloquée jusqu'à correction.


## Démarrage rapide
    git clone https://github.com/krimobenji/securegate.git
    cd securegate
    make setup
    make test

## Prérequis
- Linux, macOS ou Windows avec WSL
- Git, Python 3.11 ou plus, Make

## Commandes disponibles
(Lancez `make` et recopiez la liste.)

## État d'avancement
- [x] Sprint 1 : socle (application /health, tests, Makefile)
- [x] Sprint 2 : application complète
- [x] Sprint 3 : contrôles de sécurité
- [ ] Sprint 4 : orchestrateur et blocage
- [ ] Sprint 5 : lancement en deux étapes et recette
- [ ] Sprint 6 : extensions et soutenance

## API de l'application cible
| Route | Rôle | Codes |
|---|---|---|
| GET /health | État et version | 200 |
| POST /register | Créer un compte (mot de passe haché PBKDF2) | 201, 400, 409 |
| POST /login | Se connecter | 200, 401 |
| GET /users?name=... | Rechercher des utilisateurs | 200, 400 |

Couverture de code : `make coverage` (seuil bloquant à 80 %).

## Contrôles de sécurité
| Commande | Contrôle | Outil |
|---|---|---|
| `make secrets` | Secrets écrits en dur | Détecteur local |
| `make bandit` | Pratiques dangereuses (gravité MEDIUM et plus) | Bandit |
| `make semgrep` | Requêtes SQL construites par concaténation | Règles Semgrep maison |
| `make securite` | Les trois à la suite, arrêt au premier échec | |

## Catalogue de défauts fictifs
| Défaut | Description | Détecté par |
|---|---|---|
| `sqli` | Requête SQL construite par concaténation | Bandit, Semgrep |
| `secret` | Mot de passe fictif écrit en clair | Détecteur de secrets |
| `weakhash` | Hachage faible MD5 | Bandit |
| `bug` | Erreur fonctionnelle (409 devenu 200) | pytest |

Injecter : `make defect NAME=sqli` — Corriger : `make fix NAME=sqli` — Tout remettre sain : `make fix-all`.

## Chaîne DevSecOps (Sprint 4)

Lancer toute la chaîne de contrôles : `make pipeline` (ou `python3 pipeline/devsecops.py`).

La chaîne s'arrête au premier échec et la livraison est alors bloquée.

| Étape | Contrôle | Code si échec |
|---|---|---|
| 1 | Tests fonctionnels et couverture (80 % minimum) | 10 |
| 2 | Démarrage réel de l'application (/health) | 15 |
| 3 | Détection de secrets | 20 |
| 4 | Analyse Bandit | 30 |
| 5 | Règles Semgrep | 40 |

Autres codes : `2` environnement incomplet (outil manquant), `64` mauvaise utilisation de la commande.

Options : `make pipeline ARGS="--keep-going"` (tout voir), `ARGS="--stages 1,3"` (étapes choisies),
`ARGS="--strict"` (Bandit signale aussi les alertes faibles). Un contrôle partiel n'autorise jamais la livraison.

Chaque exécution laisse ses traces dans `rapports/AAAA-MM-JJ_HHMMSS/` (console.log, report.json, junit.xml)
et une ligne dans `rapports/historique.log`. Ce dossier n'est pas versionné.

Recette : voir `docs/recette_sprint4.md`.

## Installation en deux étapes (Sprint 5)

1. **Installer** : `sh scripts/install.sh`
   Crée l'environnement virtuel `.venv`, installe les dépendances, active les hooks Git et lance le diagnostic.
2. **Utiliser** : `make pipeline`

Ensuite, chaque `git commit` (contrôle rapide : secrets, Bandit, Semgrep) et chaque `git push`
(chaîne complète) est contrôlé automatiquement : si la livraison n'est pas autorisée, l'opération est refusée.

Un problème ? `make doctor` diagnostique l'environnement et indique le correctif.
Les hooks peuvent être désactivés avec `make unhooks` et réactivés avec `make hooks`.
Limite connue : `git commit --no-verify` contourne les hooks locaux (le contrôle côté serveur est prévu au Sprint 6).

## Docker

- `make docker-up` : lance l'application dans un conteneur (http://127.0.0.1:5000), `make docker-down` pour l'arrêter.
- `make docker-pipeline` : lance toute la chaîne SecureGate dans un conteneur, sans rien installer (seul Docker est requis).
  Pour lire le code de retour précis (10, 20, 30...) : `docker compose run --rm securegate; echo $?`

Recette du Sprint 5 : voir `docs/recette_sprint5.md`.

## Journal des contrôles

Chaque contrôle (commit, push, lancement manuel) est enregistré dans `rapports/securegate.db` :
origine, projet, branche, auteur, commit, verdict, code, étape bloquante et détail des problèmes.

- `make journal` affiche les derniers événements (`make journal ARGS="-n 50"` pour plus).
- Le hook `post-commit` relie chaque commit à son contrôle. Un commit créé avec `git commit --no-verify`
  est enregistré en `NON_CONTROLE` : le contournement est visible.
- Limite : un `git push --no-verify` n'est pas détectable en local (le contrôle côté serveur le rattrapera).
- Le journal n'est pas versionné (dossier `rapports/`).
