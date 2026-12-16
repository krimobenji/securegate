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


# ---------------------------------------------------------------- étape 6.3 : chaîne d'approvisionnement

TRIVY_ACTION_SAINE = "aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1"  # v0.35.0, seule version non piratée en mars 2026


def etapes_du_job(nom):
    """Texte du job `nom` du workflow."""
    t = texte()
    debut = re.search(r"^  %s:\n" % nom, t, re.M)
    assert debut, "job absent : " + nom
    suite = re.search(r"^  [\w-]+:\n", t[debut.end():], re.M)
    return t[debut.start(): debut.end() + suite.start()] if suite else t[debut.start():]


def test_trivy_n_est_utilise_que_dans_la_version_non_piratee():
    utilisations = re.findall(r"^\s*(?:- )?uses:\s*(aquasecurity/\S+)", texte(), re.M)
    assert len(utilisations) == 2
    assert set(utilisations) == {TRIVY_ACTION_SAINE}, "version de l'action Trivy non sûre : %s" % utilisations
    assert not re.search(r"version:\s*['\"]?latest", texte())
    assert "# v0.35.0" in texte()


def test_les_dependances_sont_controlees_avant_d_etre_installees():
    approvisionnement = etapes_du_job("approvisionnement")
    assert "requirements-dev.txt\n" not in approvisionnement.replace("grep -i '^cyclonedx-bom==' requirements-dev.txt", "")
    assert "pip install -r" not in approvisionnement
    assert "needs: approvisionnement" in etapes_du_job("chaine")
    # l'image Docker (qui installe les paquets) n'est construite qu'après les contrôles : pas de « if: always() » sur cette étape
    construction = re.search(r"- name: Construire l'image Docker[^\n]*\n(\s+if:[^\n]*\n)?", approvisionnement)
    assert construction and construction.group(1) is None
    assert approvisionnement.index("scripts/supplychain.py") < approvisionnement.index("docker build")
    assert approvisionnement.index("trivy_rapport.py rapports/trivy/dependances.json") < approvisionnement.index("docker build")


def test_la_decision_sur_trivy_est_prise_par_securegate_et_bloque_en_cas_d_echec():
    approvisionnement = etapes_du_job("approvisionnement")
    assert approvisionnement.count('exit-code: "0"') == 2  # Trivy produit les rapports, scripts/trivy_rapport.py décide
    assert "python scripts/trivy_rapport.py rapports/trivy/dependances.json" in approvisionnement
    assert "python scripts/trivy_rapport.py --image rapports/trivy/image.json" in approvisionnement
    # les dépendances Python restent en règle stricte (pas d'option --image)
    assert "trivy_rapport.py --image rapports/trivy/dependances.json" not in approvisionnement
    assert "python scripts/supplychain.py --exiger-reseau" in approvisionnement
    assert approvisionnement.count("trivyignores: .trivyignore.yaml") == 2
    assert "scan-ref: rapports/sbom/sbom.cdx.json" in approvisionnement and "image-ref: securegate:ci" in approvisionnement


def test_les_rapports_et_le_sbom_sont_conserves_meme_en_cas_d_echec():
    approvisionnement = etapes_du_job("approvisionnement")
    assert len(re.findall(r"if: always\(\)\n\s+uses: actions/upload-artifact@", approvisionnement)) == 2
    assert "name: sbom-cyclonedx" in approvisionnement and "if-no-files-found: error" in approvisionnement


def test_chaque_exception_trivy_est_justifiee_et_datee():
    fichier = (RACINE / ".trivyignore.yaml").read_text(encoding="utf-8")
    actif = "\n".join(l for l in fichier.splitlines() if not l.lstrip().startswith("#"))
    assert "vulnerabilities:" in actif
    exceptions = len(re.findall(r"^\s*- id:", actif, re.M))
    assert len(re.findall(r"^\s+statement:\s*\S", actif, re.M)) == exceptions
    assert len(re.findall(r"^\s+expired_at:\s*\d{4}-\d{2}-\d{2}", actif, re.M)) == exceptions


def test_l_image_docker_applique_les_correctifs_debian():
    dockerfile = (RACINE / "Dockerfile.securegate").read_text(encoding="utf-8")
    assert "apt-get upgrade -y" in dockerfile
    assert dockerfile.index("apt-get update") < dockerfile.index("apt-get upgrade -y")
