"""Tests du contrôle côté serveur écrit par « securegate init » dans les projets clients."""
import re
import subprocess
from pathlib import Path

import pytest

from pipeline import ci_client, cli

RACINE = Path(__file__).resolve().parent.parent
MOTEUR_FICTIF = ("krimobenji/securegate", "a" * 40)


@pytest.fixture(autouse=True)
def sans_variables_git(monkeypatch):
    import os
    for nom in [n for n in os.environ if n.startswith("GIT_")]:
        monkeypatch.delenv(nom)


def git(dossier, *args):
    return subprocess.run(["git", *args], cwd=dossier, capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(ci_client, "reference_du_moteur", lambda moteur: MOTEUR_FICTIF)
    dossier = tmp_path / "client"
    (dossier / "src").mkdir(parents=True)
    (dossier / "src" / "a.py").write_text("x = 1\n")
    git(dossier, "init", "-q")
    return dossier


def workflow(dossier):
    return dossier / ci_client.CHEMIN


def test_init_cree_le_workflow_avec_la_version_exacte_de_securegate(client, capsys):
    assert cli.main(["init", "--cible", str(client)]) == 0
    texte = workflow(client).read_text(encoding="utf-8")
    assert "repository: krimobenji/securegate" in texte and "ref: " + "a" * 40 in texte
    assert "pipeline/devsecops.py --cible projet --source ci" in texte
    assert "securegate.yml créé" in capsys.readouterr().out


def test_le_workflow_client_respecte_les_regles_de_securite():
    texte = ci_client.contenu(*MOTEUR_FICTIF)
    actions = re.findall(r"^\s*uses:\s*(\S+)\s*(#.*)?$", texte, re.M)
    assert len(actions) == 5
    for cible, commentaire in actions:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", cible) and re.search(r"v\d+\.\d+\.\d+", commentaire)
    assert re.search(r"^permissions:\n  contents: read\n", texte, re.M) and not re.search(r":\s*write\b", texte)
    assert "pull_request_target" not in texte and "${{" not in texte
    assert texte.count("persist-credentials: false") == 2


def test_les_actions_du_client_sont_celles_verifiees_pour_securegate():
    ici = set(re.findall(r"uses:\s*(\S+@[0-9a-f]{40})", (RACINE / ".github/workflows/securegate.yml").read_text(encoding="utf-8")))
    assert set(re.findall(r"uses:\s*(\S+@[0-9a-f]{40})", ci_client.contenu(*MOTEUR_FICTIF))) <= ici


def test_les_bibliotheques_du_client_sont_analysees_avant_d_etre_installees():
    texte = ci_client.contenu(*MOTEUR_FICTIF)
    ordre = [texte.index(m) for m in ("scripts/supplychain.py", "trivy_rapport.py", 'install --quiet -r "projet/', "devsecops.py")]
    assert ordre == sorted(ordre)


def test_un_workflow_existant_est_conserve_sauf_avec_forcer(client):
    workflow(client).parent.mkdir(parents=True)
    workflow(client).write_text("name: le mien\n")
    assert cli.main(["init", "--cible", str(client)]) == 0
    assert workflow(client).read_text() == "name: le mien\n"
    assert cli.main(["init", "--cible", str(client), "--forcer"]) == 0
    assert "SecureGate" in workflow(client).read_text(encoding="utf-8")


def test_pas_de_workflow_github_sans_github_ou_si_refuse(client, tmp_path, capsys):
    assert cli.main(["init", "--cible", str(client), "--sans-ci"]) == 0 and not workflow(client).exists()
    git(client, "remote", "add", "origin", "https://gitlab.com/equipe/projet.git")
    assert cli.main(["init", "--cible", str(client)]) == 0 and not workflow(client).exists()
    assert "n'est pas hébergé sur GitHub" in capsys.readouterr().out
    git(client, "remote", "set-url", "origin", "git@github.com:equipe/projet.git")
    assert cli.main(["init", "--cible", str(client)]) == 0 and workflow(client).exists()


def test_status_signale_l_absence_du_controle_serveur(client, capsys):
    cli.main(["init", "--cible", str(client), "--sans-ci"])
    cli.main(["status", "--cible", str(client)])
    assert "GitHub Actions  : absent" in capsys.readouterr().out
    cli.main(["init", "--cible", str(client)])
    cli.main(["status", "--cible", str(client)])
    assert "securegate.yml présent" in capsys.readouterr().out


@pytest.mark.parametrize("adresse,attendu", [
    ("https://github.com/krimobenji/securegate.git", "krimobenji/securegate"),
    ("https://github.com/krimobenji/securegate", "krimobenji/securegate"),
    ("git@github.com:krimobenji/securegate.git", "krimobenji/securegate"),
    ("https://moi:JETON-PRIVE@github.com/krimobenji/securegate.git", "krimobenji/securegate"),
    ("https://gitlab.com/krimobenji/securegate.git", None),
    ("/tmp/depot.git", None),
])
def test_depot_github_ne_garde_que_le_nom_jamais_le_jeton(tmp_path, adresse, attendu):
    git(tmp_path, "init", "-q")
    git(tmp_path, "remote", "add", "origin", adresse)
    assert ci_client.depot_github(tmp_path) == attendu


def test_reference_du_moteur_prend_la_version_publiee_pas_le_travail_local(tmp_path):
    amont, moteur = tmp_path / "amont", tmp_path / "moteur"
    amont.mkdir()
    git(amont, "init", "-q", "-b", "main")
    identite = ("-c", "user.name=t", "-c", "user.email=t@t")
    git(amont, *identite, "commit", "-q", "--allow-empty", "-m", "publié")
    publie = git(amont, "rev-parse", "HEAD")
    git(tmp_path, "clone", "-q", str(amont), str(moteur))
    assert ci_client.reference_du_moteur(moteur) is None  # l'origine n'est pas GitHub
    git(moteur, "remote", "set-url", "origin", "https://github.com/krimobenji/securegate.git")
    git(moteur, *identite, "commit", "-q", "--allow-empty", "-m", "resté sur ce poste")
    assert ci_client.reference_du_moteur(moteur) == ("krimobenji/securegate", publie)


def test_moteur_sans_version_publiee_le_dit_et_n_ecrit_rien(client, monkeypatch, capsys):
    monkeypatch.setattr(ci_client, "reference_du_moteur", lambda moteur: None)
    assert cli.main(["init", "--cible", str(client)]) == 0 and not workflow(client).exists()
    assert "introuvable" in capsys.readouterr().out
