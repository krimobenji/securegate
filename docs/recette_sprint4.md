# Recette du Sprint 4 : chaîne DevSecOps SecureGate

Date : 2026-12-01. Exécutée par : BENJELLOUN Abdelkrim.

| Test | Scénario | Résultat attendu | Résultat obtenu | Preuve |
|---|---|---|---|---|
| RT-01 | Chaîne sur le code sain | LIVRAISON AUTORISÉE, code 0 | OK | docs/preuves/abdelkrim/RT01_chaine_saine.txt |
| RT-02 | Faille SQL injectée (`sqli`) | LIVRAISON BLOQUÉE, étape 4/5, règle B608, code 30 | OK | docs/preuves/abdelkrim/RT02_faille_bloquee.txt |
| RT-03 | Correction puis même commande | LIVRAISON AUTORISÉE, code 0, traces des deux exécutions conservées | OK | docs/preuves/abdelkrim/RT03_apres_correction.txt, RT03_historique.txt |

## Codes de retour vérifiés

| Code | Signification |
|---|---|
| 0 | livraison autorisée (ou contrôle partiel réussi) |
| 10 | tests ou couverture en échec |
| 15 | l'application ne démarre pas |
| 20 | secret détecté |
| 30 | alerte Bandit |
| 40 | règle Semgrep |
| 2 | environnement incomplet (outil manquant) |
| 64 | mauvaise utilisation de la commande |

Tests automatiques de l'orchestrateur : tests/test_pipeline.py (22 tests).
