# Recette du Sprint 5 : hooks Git, installation, diagnostic, démonstration, Docker

Date : 2026-12-05. Exécutée par : BENJELLOUN Abdelkrim.

| Test | Scénario | Résultat attendu | Résultat obtenu | Preuve |
|---|---|---|---|---|
| RT-04 | Secret injecté, `git commit` | Commit refusé (code 20), aucun commit créé | OK | docs/preuves/abdelkrim/RT04_commit_secret_refuse.txt |
| RT-05 | Bug de test injecté | Commit accepté, `git push` refusé (code 10) | OK | docs/preuves/abdelkrim/RT05_bug_commit_ok_push_refuse.txt |
| RT-06 | Hooks désactivés puis `doctor` | ERREUR et code 2, puis PRÊT et code 0 après réactivation | OK | docs/preuves/abdelkrim/RT06_doctor_hooks.txt |
| RT-07 | `make demo` | 9/9 résultats conformes, code 0 | OK | docs/preuves/abdelkrim/RT07_demo_automatique.txt |
| RT-08 | Faille SQL, chaîne dans un conteneur Docker | LIVRAISON BLOQUÉE, code 30 | OK | docs/preuves/abdelkrim/RT08_chaine_docker_faille.txt |

## Fonctionnement vérifié
- Hook `pre-commit` : contrôle rapide (étapes 3 à 5 : secrets, Bandit, Semgrep).
- Hook `pre-push` : chaîne complète (étapes 1 à 5).
- Installation en une commande (`sh scripts/install.sh`), testée sur un clone neuf.
- Diagnostic `make doctor`, code 2 en cas d'erreur.

## Limites connues
- Les hooks sont locaux : `git commit --no-verify` les contourne. Un contrôle côté serveur (GitHub Actions) est prévu au Sprint 6.
- Les hooks ne sont pas copiés par `git clone` : chaque développeur lance `sh scripts/install.sh` (ou `make hooks`).
- Le hook de commit contrôle le contenu du dossier de travail, pas uniquement les fichiers ajoutés à l'index.

Tests automatiques : tests/test_sprint5.py (18 tests).
