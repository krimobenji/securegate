"""Tests de l'étape 6.1 : le workflow GitHub Actions respecte les règles de sécurité du projet."""
import re
from pathlib import Path

from dashboard import app as tableau
from pipeline import journal

RACINE = Path(__file__).resolve().parent.parent
WORKFLOW = RACINE / ".github" / "workflows" / "securegate.yml"
EXPRESSIONS_AUTORISEES = {"matrix.python", "github.ref"}


def texte():
    return WORKFLOW.read_text(encoding="utf-8")


def test_le_workflow_existe_et_lance_la_chaine_complete():
    t = texte()
    assert "python pipeline/devsecops.py --source ci --keep-going" in t
    assert "requirements-dev.txt" in t
    assert re.search(r"^on:\n  push:\n", t, re.M) and "pull_request:" in t and "workflow_dispatch:" in t


def test_chaque_action_tierce_est_epinglee_par_numero_de_commit():
    utilisations = re.findall(r"^\s*(?:- )?uses:\s*(\S+)\s*(#.*)?$", texte(), re.M)
    assert len(utilisations) >= 3
    for cible, commentaire in utilisations:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", cible), "action non épinglée : " + cible
        assert re.search(r"v\d+\.\d+\.\d+", commentaire), "version absente en commentaire : " + cible


def test_jeton_en_lecture_seule_et_pas_de_declencheur_dangereux():
    t = texte()
    assert re.search(r"^permissions:\n  contents: read\n", t, re.M)
    assert not re.search(r":\s*write\b", t)
    assert "pull_request_target" not in t and "workflow_run" not in t


def test_aucune_donnee_externe_dans_les_commandes():
    expressions = {e.strip() for e in re.findall(r"\$\{\{(.*?)\}\}", texte())}
    assert expressions <= EXPRESSIONS_AUTORISEES, expressions - EXPRESSIONS_AUTORISEES
    for commande in re.findall(r"^\s*run:\s*(.*)$", texte(), re.M):
        assert "${{" not in commande


def test_la_matrice_contient_la_version_python_de_l_image_docker():
    docker = re.search(r"^FROM python:(\d+\.\d+)", (RACINE / "Dockerfile.securegate").read_text(), re.M).group(1)
    versions = re.search(r"python: \[(.*?)\]", texte()).group(1)
    assert '"%s"' % docker in versions


def test_les_traces_sont_conservees_meme_en_cas_d_echec():
    t = texte()
    assert re.search(r"if: always\(\)\n\s+uses: actions/upload-artifact@", t)
    assert "path: rapports/" in t and "retention-days:" in t


def test_origine_ci_connue_du_journal_et_du_tableau_de_bord():
    assert "ci" in journal.SOURCES
    assert set(journal.SOURCES) <= set(tableau.ORIGINES)
