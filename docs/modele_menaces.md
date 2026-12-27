# Modèle de menaces de SecureGate

Ce document répond à la catégorie OWASP **A06 (conception non sécurisée)** : avant de coder, on écrit ce qu'il faut protéger,
qui pourrait attaquer, et par où.

## Ce qu'il faut protéger

| Donnée | Pourquoi c'est sensible |
|---|---|
| Journal des contrôles (SQLite) | il prouve qui a livré quoi ; le falsifier cacherait un contournement |
| Jetons des machines (`sg_...`) | ils donnent le droit d'écrire dans le journal central |
| Mot de passe du chef de projet | il donne accès au tableau de bord |
| Fichier `~/.securegate/client.json` | il contient le jeton de la machine |
| Code source des projets contrôlés | les alertes citent des chemins, des lignes et des règles |

## Qui pourrait attaquer

- **Un développeur pressé** qui contourne les contrôles (`git commit --no-verify`).
- **Une machine compromise** qui envoie de faux événements au serveur central.
- **Un attaquant sur le réseau** qui écoute ou rejoue les envois entre un poste et le serveur.
- **Un projet client piégé** : un `securegate.json` ou un dépôt qui tente d'exécuter du code ou d'écrire hors du projet.
- **Un visiteur du tableau de bord** qui cherche à injecter du script (XSS) ou une requête (SQL).

## Protections prévues

| Menace | Protection | Où |
|---|---|---|
| Contournement par `--no-verify` | le hook `post-commit` signale le commit « sans contrôle » ; GitHub Actions rejoue tout et la fusion est refusée | `hooks/post-commit`, `.github/workflows/`, `pipeline/ci_client.py` |
| Faux événements | jeton par machine (haché en base), validation stricte, rejet des événements invalides | `dashboard/central.py` |
| Écoute du réseau | jeton transmis en en-tête, usage conseillé derrière HTTPS (voir `docs/guide_chef_de_projet.md`) | `pipeline/synchro.py` |
| Projet piégé | commandes lues sans shell, noms de projet validés, hooks existants jamais écrasés | `pipeline/projet.py`, `pipeline/cli.py` |
| XSS sur le tableau de bord | échappement automatique, politique CSP stricte, aucun script en ligne | `dashboard/app.py` |
| Injection SQL | requêtes paramétrées uniquement | `pipeline/journal.py`, `dashboard/` |
| Bibliothèque piégée, action GitHub piratée | analyse avant installation (OSV, PyPI, Trivy), actions et SecureGate fixés par numéro de commit | `security/supplychain.py`, `.github/workflows/`, `pipeline/ci_client.py` |
| Fuite du jeton | fichier de configuration en mode `0600` ; jeton affiché une seule fois à sa création, stocké haché sur le serveur | `pipeline/synchro.py`, `dashboard/central.py` |

## Risques acceptés

- Un développeur déterminé peut désactiver ses hooks locaux : SecureGate **détecte** et **signale**, il ne peut pas empêcher.
  Le contrôle non contournable est celui du serveur : GitHub Actions, rendu obligatoire par la protection de la branche principale.
- Le serveur central n'est pas chiffré par lui-même : il faut le placer derrière un proxy HTTPS.
