"""Contrôle côté serveur d'un projet client : le workflow GitHub Actions écrit par « securegate init ».

Les hooks Git tournent sur le poste du développeur : « git commit --no-verify » les contourne. Ce workflow rejoue les
contrôles sur un serveur de GitHub. Rendu obligatoire sur la branche principale, il ne peut plus être contourné.

SecureGate y est récupéré à un numéro de commit précis (jamais « la dernière version ») : personne ne peut changer les
contrôles d'un projet client sans que ce fichier change, donc sans que cela se voie dans une Pull Request.
"""
import re
import subprocess

CHEMIN = ".github/workflows/securegate.yml"
NOM_DU_CONTROLE = "SecureGate"
MOTIF_GITHUB = re.compile(r"github\.com[:/]([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+?)(?:\.git)?/?$")
MOTIF_COMMIT = re.compile(r"^[0-9a-f]{40}$")

GABARIT = """# Contrôle SecureGate côté serveur, généré par « securegate init ».
# Contrairement aux hooks Git, il ne peut pas être contourné avec « --no-verify ».
# À faire une fois sur GitHub : Settings > Rules > Rulesets, protéger la branche principale et exiger le contrôle « %(controle)s ».
#
# Chaque action et SecureGate lui-même sont fixés par un numéro de commit complet : un tag piraté ne change rien ici.
name: SecureGate

on:
  push:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  securegate:
    name: %(controle)s
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    steps:
      - name: Récupérer le projet
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683  # v4.2.2
        with:
          path: projet
          persist-credentials: false

      - name: Récupérer SecureGate (version fixée)
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683  # v4.2.2
        with:
          repository: %(depot)s
          ref: %(commit)s
          path: moteur
          persist-credentials: false

      - name: Installer Python
        uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065  # v5.6.0
        with:
          python-version: "3.12"

      - name: Installer SecureGate
        run: |
          python -m venv moteur/.venv
          moteur/.venv/bin/python -m pip install --quiet -r moteur/requirements-dev.txt
          mkdir -p rapports
          if [ -f projet/.trivyignore.yaml ]; then cp projet/.trivyignore.yaml exceptions-trivy.yaml
          else echo "vulnerabilities: []" > exceptions-trivy.yaml; fi

      # Les bibliothèques du projet sont analysées AVANT d'être installées : un paquet piégé ne doit pas pouvoir s'exécuter.
      - name: Paquets suspects (malveillants, typosquatting, imports non déclarés)
        if: hashFiles('projet/requirements*.txt') != ''
        run: moteur/.venv/bin/python moteur/scripts/supplychain.py --cible projet --sortie rapports/supplychain --exiger-reseau

      - name: Trivy, vulnérabilités connues des bibliothèques
        uses: aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1  # v0.35.0
        with:
          scan-type: fs
          scan-ref: projet
          scanners: vuln
          format: json
          output: rapports/dependances.json
          exit-code: "0"
          trivyignores: exceptions-trivy.yaml
          hide-progress: true

      - name: Décision sur les vulnérabilités (CRITICAL/HIGH bloquent)
        run: moteur/.venv/bin/python moteur/scripts/trivy_rapport.py rapports/dependances.json

      # Adaptez cette étape si votre projet s'installe autrement (Poetry, pyproject.toml...).
      - name: Installer les bibliothèques du projet
        run: |
          python -m venv projet/.venv
          for fichier in requirements.txt requirements-dev.txt; do
            if [ -f "projet/$fichier" ]; then projet/.venv/bin/python -m pip install --quiet -r "projet/$fichier"; fi
          done
          # l'outil de test n'est ajouté (à la version de SecureGate) que si le projet ne l'installe pas lui-même
          projet/.venv/bin/python -c "import pytest" 2>/dev/null \\
            || projet/.venv/bin/python -m pip install --quiet "$(grep -i '^pytest==' moteur/requirements.txt)"
          projet/.venv/bin/python -c "import pytest_cov" 2>/dev/null \\
            || projet/.venv/bin/python -m pip install --quiet "$(grep -i '^pytest-cov==' moteur/requirements.txt)"

      - name: Chaîne SecureGate (5 contrôles)
        run: moteur/.venv/bin/python moteur/pipeline/devsecops.py --cible projet --source ci --keep-going

      - name: Conserver les traces
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02  # v4.6.2
        with:
          name: traces-securegate
          path: |
            rapports/
            moteur/rapports/
          if-no-files-found: ignore
          retention-days: 30
"""


def git(dossier, *args):
    try:
        r = subprocess.run(["git", *args], cwd=dossier, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def depot_github(dossier):
    """« proprietaire/depot » si l'origine du dépôt est sur GitHub, sinon None (l'adresse peut contenir un jeton : on ne garde que cela)."""
    trouve = MOTIF_GITHUB.search(git(dossier, "remote", "get-url", "origin"))
    return "%s/%s" % trouve.groups() if trouve else None


def heberge_sur_github(cible):
    """Vrai si l'origine est GitHub, ou s'il n'y a pas encore d'origine (projet tout neuf)."""
    return not git(cible, "remote", "get-url", "origin") or depot_github(cible) is not None


def reference_du_moteur(moteur):
    """(dépôt, commit) de la dernière version publiée de SecureGate connue de ce poste, ou None.

    On prend origin/main et non HEAD : un commit resté sur ce poste serait introuvable pour GitHub.
    """
    depot, commit = depot_github(moteur), git(moteur, "rev-parse", "origin/main")
    return (depot, commit) if depot and MOTIF_COMMIT.match(commit) else None


def contenu(depot, commit):
    return GABARIT % {"controle": NOM_DU_CONTROLE, "depot": depot, "commit": commit}
