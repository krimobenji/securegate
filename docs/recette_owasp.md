# Recette de la phase C : couverture OWASP Top 10 (2025)

Exécutée par : BENJELLOUN Abdelkrim. Les preuves sont dans `docs/preuves/abdelkrim/`.

| Test | Scénario | Résultat attendu | Résultat obtenu | Preuve |
|---|---|---|---|---|
| RT-09 | `securegate check` sur `examples/projet-sain` (copié hors du dépôt) | LIVRAISON AUTORISÉE, aucun avertissement | OK | RT09_exemple_sain.txt |
| RT-10 | `securegate check --keep-going` sur `examples/projet-owasp` | BLOQUÉE ; alertes classées par catégorie OWASP (A01, A02, A04, A05, A08...) et avertissements A01, A03, A06 | OK | RT10_exemple_owasp.txt |
| RT-11 | Une seule erreur avalée (`except ValueError: pass`) : niveau `haute`, puis niveau `moyenne` dans `securegate.json` | AUTORISÉE avec 1 avertissement A10, puis BLOQUÉE (code 40) | OK | RT11_niveau_haute_moyenne.txt |
| RT-12 | Règle placée dans `owasp.ignorer`, puis commentaire `# nosemgrep` | l'alerte disparaît, la livraison est autorisée | OK | RT12_regle_ignoree.txt |
| RT-13 | `requirements.txt` avec `--index-url http://...` | BLOQUÉE (code 40), catégorie A03 | OK | RT13_source_http.txt |
| RT-14 | Page **OWASP** du tableau de bord après RT-10 et RT-11 | 10 catégories, couverture et limites visibles, compteurs non nuls | OK (capture à joindre) | RT14_dashboard_owasp.png |

## Fonctionnement vérifié automatiquement

- 30 règles Semgrep réparties dans 8 fichiers (`security/semgrep/owasp/`), **chacune avec au moins un cas signalé et un cas toléré**
  (`tests/owasp_cas/`). Le test compare exactement les alertes trouvées et les alertes attendues : aucune alerte manquante, aucune fausse alerte.
- Classement Bandit, secrets et anciennes règles vers les catégories OWASP (`security/owasp.py`).
- Contrôle des dépendances (A03) et du modèle de menaces (A06) (`security/dependances.py`).
- Gravités : haute bloque, moyenne avertit ; `owasp.niveau`, `owasp.ignorer` et `# nosemgrep` testés sur des projets clients.
- Des règles Semgrep invalides **bloquent** la chaîne (règle `semgrep-erreur`) au lieu de passer en silence.
- Le serveur central ne conserve qu'un code de catégorie valide ; les avertissements et la catégorie apparaissent dans le détail d'un événement.

Tests automatiques : `tests/test_owasp.py` (37 tests), `make owasp`.

## Limites connues

- A01 (contrôle d'accès par objet), A06 (conception), A07 (parcours de connexion) et A09 (journalisation utile) ne sont détectés qu'en partie :
  la page OWASP du tableau de bord affiche, pour chaque catégorie, ce que SecureGate ne voit pas.
- A03 : les vulnérabilités publiées des paquets (Trivy, OSV, PyPI) ne sont analysées qu'en CI, pas dans les hooks (voir docs/recette_sprint6.md).
- Les règles analysent le Python ; Semgrep ignore par défaut les dossiers nommés `tests`.
