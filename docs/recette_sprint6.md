# Recette du Sprint 6 : intégration continue, SBOM, Trivy, chaîne d'approvisionnement

Exécutée par : BENJELLOUN Abdelkrim. Les cases « Résultat obtenu » et « Preuve » se remplissent au fil des exécutions.

| Test | Scénario | Résultat attendu | Résultat obtenu | Preuve |
|---|---|---|---|---|
| RT-15 | Push d'une branche sans défaut | Workflow SecureGate vert : job `approvisionnement`, puis `chaine` en Python 3.12 et 3.14 | OK (6.1, 6.2) | docs/preuves/abdelkrim/RT15_actions_liste.png, RT15_actions_detail.png |
| RT-16 | Secret commité sur une branche jetable (`git push --no-verify`) | Job `chaine` rouge à l'étape 3 (code 20) malgré le contournement des hooks | Non exécuté sur ce dépôt ; scénario repris chez le client fictif (RT-27) | – |
| RT-17 | Télécharger l'artefact `sbom-cyclonedx` | Fichier CycloneDX 1.6 listant les 14 dépendances de `requirements.txt` | Non exécuté (l'artefact est produit à chaque run vert) | – |
| RT-18 | Push après 6.3c (exception `mcp`) | Job `approvisionnement` vert, puis `chaine` en 3.12 et 3.14 | OK (runs #7 et #8, 2026-12-16) | docs/preuves/abdelkrim/S6_historique_actions.png |
| RT-18b | Premier run après 6.3 (image `python:3.12-slim` + git) | Job `approvisionnement` rouge à « Décision sur les vulnérabilités de l'image » : dizaines de HIGH Debian (util-linux, expat, git, libc…), presque toutes sans correctif | OK (blocage réel, 2026-12-15) | docs/preuves/abdelkrim/RT18b_image_bloquee.png |
| RT-18c | Run après 6.3b (règle de l'image assouplie pour les failles sans correctif) | 69 failles CRITICAL/HIGH sans correctif en avertissement séparé ; une seule bloquante : `mcp 1.29.0` (CVE-2026-115563), dépendance indirecte de Semgrep | OK (blocage réel, 2026-12-16) | docs/preuves/abdelkrim/RT18c_image_mcp.png |
| RT-19 | `urllib3==1.26.4` ajouté à `requirements.txt` sur une branche jetable | Job `approvisionnement` rouge : Trivy signale HIGH avec la version corrigée (1.26.5) ; le job `chaine` n'est PAS lancé (« skipped ») | Non exécuté (RT-18b et RT-18c montrent déjà des blocages réels par Trivy) | – |
| RT-20 | Projet local avec `import numpy` sans déclaration et `reqeusts==2.0.0` dans `requirements.txt` | `scripts/supplychain.py` : constats `typosquatting` (reqeusts → requests) et `import-non-declare` (numpy), gravité Haute, code de sortie 1 ; la même vérification hors ligne est faite par la chaîne locale (étape 5, code 40) | Non exécuté ; scénario repris par la scène « partenaire » de la simulation (RT-26) | – |
| RT-21 | Règle GitHub `protection-main` | Active, aucune exception, cible `main`, Pull Request et 3 contrôles obligatoires | OK (2026-12-15) | docs/preuves/abdelkrim/RT21_ruleset_main.png |
| RT-22 | `git push origin main` direct | Hook local « autorisé », puis refus de GitHub (`GH013`) | OK (2026-12-15) | docs/preuves/abdelkrim/RT22_push_main_refuse.png |
| RT-23 | Pull Request #5 `sprint6` vers `main` | Fusion impossible tant qu'un contrôle est rouge, puis « All checks have passed » et fusion | OK (2026-12-16) | docs/preuves/abdelkrim/RT23_pr_bloquee.png, RT23_pr_controles.png |

## Procédures

**RT-16 (branche jetable, jamais fusionnée).**
```bash
git switch -c ci-test-defaut
printf 'password = "azerty-admin-2024"\n' >> app/config_test.py
git add app/config_test.py && git commit --no-verify -m "test CI : secret volontaire"
git push -u origin ci-test-defaut
```
Onglet Actions : le job `chaine` doit être rouge. Puis : `git switch sprint6 && git branch -D ci-test-defaut && git push origin --delete ci-test-defaut`. Ne pas ouvrir de pull request.

**RT-19 (branche jetable, jamais fusionnée).**
```bash
git switch -c ci-test-vuln
echo "urllib3==1.26.4" >> requirements.txt
git add requirements.txt && git commit --no-verify -m "test CI : dépendance vulnérable volontaire"
git push -u origin ci-test-vuln
```
Même nettoyage ensuite. On n'utilise **pas** de vrai paquet typosquatté pour ce test : l'installer, même pour un test, exécuterait son code.
Le typosquatting se teste en local (RT-20), où seul le nom est lu et rien n'est installé.

**RT-20.**
```bash
mkdir /tmp/projet-appro && cd /tmp/projet-appro
printf 'reqeusts==2.0.0\nFlask==3.1.3\n' > requirements.txt
printf 'import flask\nimport numpy\n' > main.py
python3 ~/securegate/scripts/supplychain.py --cible .
```
(La partie en ligne peut échouer hors CI ; les constats hors ligne apparaissent quand même.)

## Règles du Sprint 6 (rappel)
- Image Docker : CRITICAL/HIGH avec correctif publié → **bloque** ; sans correctif publié → avertissement séparé « à surveiller » (décision 6.3b, après RT-18b).
- CRITICAL ou HIGH (Trivy, dépendances Python), paquet malveillant, paquet ou version introuvable, version retirée, import non déclaré, typosquatting : **bloquent**.
- MEDIUM, LOW, UNKNOWN, version publiée depuis moins de 7 jours : **avertissements** visibles (résumé du run et annotations).
- Une exception Trivy se déclare dans `.trivyignore.yaml` avec justification et date d'expiration.

## Limites connues
- Trivy, OSV et PyPI sont interrogés en CI seulement. Si Internet manque, le job échoue (choix volontaire : un contrôle qui n'a pas tourné ne prouve rien).
- Seules les dépendances nommées dans `requirements*.txt` sont inventoriées ; les dépendances indirectes (celles des dépendances) apparaissent dans l'analyse de l'image Docker, pas dans le SBOM.
- Les noms proches d'un paquet connu sont comparés à une liste de 156 paquets très utilisés, pas à tout PyPI.
