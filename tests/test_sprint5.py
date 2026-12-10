"""Tests du Sprint 5 : diagnostic (doctor), hooks Git et démonstration."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from scripts import demo, doctor

RACINE = Path(__file__).resolve().parent.parent
FAUSSE_CHAINE = (
    "import sys\n"
    "open('args.txt', 'w').write(' '.join(sys.argv[1:]))\n"
    "sys.exit(int(open('code.txt').read()))\n"
)


@pytest.fixture(autouse=True)
def sans_variables_git(monkeypatch):
    """Depuis un hook Git, les variables GIT_* pointent vers le vrai dépôt : on les retire."""
    for nom in list(os.environ):
        if nom.startswith("GIT_"):
            monkeypatch.delenv(nom)


def git(dossier, *args):
    return subprocess.run(["git", *args], cwd=dossier, capture_output=True, text=True)


def nombre_de_commits(dossier):
    return int(git(dossier, "rev-list", "--count", "HEAD").stdout)


@pytest.fixture
def depot(tmp_path):
    """Un petit dépôt Git avec les vrais hooks, mais une fausse chaîne dont on choisit le code."""
    dossier = tmp_path / "projet"
    dossier.mkdir()
    git(dossier, "init", "-q")
    git(dossier, "config", "user.name", "Test")
    git(dossier, "config", "user.email", "test@example.com")
    shutil.copytree(RACINE / "hooks", dossier / "hooks")
    for nom in ("pre-commit", "pre-push", "post-commit"):
        os.chmod(dossier / "hooks" / nom, 0o755)
    (dossier / "pipeline").mkdir()
    (dossier / "pipeline" / "devsecops.py").write_text(FAUSSE_CHAINE, encoding="utf-8")
    (dossier / "code.txt").write_text("0", encoding="utf-8")
    git(dossier, "add", "-A")
    git(dossier, "commit", "-q", "-m", "initial")
    git(dossier, "config", "core.hooksPath", "hooks")
    distant = tmp_path / "distant.git"
    subprocess.run(["git", "init", "-q", "--bare", str(distant)], check=True)
    git(dossier, "remote", "add", "origin", str(distant))
    return dossier


def fixer_code(depot, code):
    (depot / "code.txt").write_text(str(code), encoding="utf-8")


def commiter(depot):
    (depot / "fichier.txt").write_text("contenu %d" % nombre_de_commits(depot), encoding="utf-8")
    git(depot, "add", "fichier.txt")
    return git(depot, "commit", "-q", "-m", "essai")


def pousser(depot):
    return git(depot, "push", "-q", "origin", "HEAD:refs/heads/essai")


def branche_distante_existe(depot):
    distant = depot.parent / "distant.git"
    return subprocess.run(["git", "--git-dir", str(distant), "rev-parse", "--verify", "refs/heads/essai"],
                          capture_output=True).returncode == 0


# ---------- hooks : pre-commit ----------
def test_pre_commit_laisse_passer_une_livraison_saine(depot):
    fixer_code(depot, 0)
    assert commiter(depot).returncode == 0
    assert nombre_de_commits(depot) == 2


@pytest.mark.parametrize("code", [10, 20, 30, 2])
def test_pre_commit_refuse_si_la_chaine_echoue(depot, code):
    fixer_code(depot, code)
    resultat = commiter(depot)
    assert resultat.returncode != 0
    assert "COMMIT REFUSÉ" in resultat.stdout + resultat.stderr
    assert nombre_de_commits(depot) == 1


def test_pre_commit_lance_les_etapes_3_a_5(depot):
    commiter(depot)
    assert (depot / "args.txt").read_text(encoding="utf-8") == "--stages 3-5 --source pre-commit"


# ---------- hooks : pre-push ----------
def test_pre_push_laisse_passer_une_livraison_saine(depot):
    fixer_code(depot, 0)
    assert pousser(depot).returncode == 0
    assert branche_distante_existe(depot)
    assert (depot / "args.txt").read_text(encoding="utf-8") == "--source pre-push"


def test_pre_push_refuse_si_la_chaine_echoue(depot):
    fixer_code(depot, 10)
    resultat = pousser(depot)
    assert resultat.returncode != 0
    assert "PUSH REFUSÉ" in resultat.stdout + resultat.stderr
    assert not branche_distante_existe(depot)


# ---------- doctor ----------
def test_doctor_python_suffisant():
    assert doctor.verifier_python()[0] == "OK"


def test_doctor_detecte_des_hooks_desactives(depot, monkeypatch):
    monkeypatch.setattr(doctor, "RACINE", depot)
    git(depot, "config", "--unset", "core.hooksPath")
    assert doctor.verifier_hooks()[0] == "ERREUR"


def test_doctor_valide_des_hooks_actifs(depot, monkeypatch):
    monkeypatch.setattr(doctor, "RACINE", depot)
    assert doctor.verifier_hooks()[0] == "OK"


def test_doctor_detecte_un_hook_non_executable(depot, monkeypatch):
    monkeypatch.setattr(doctor, "RACINE", depot)
    os.chmod(depot / "hooks" / "pre-push", 0o644)
    niveau, texte, _ = doctor.verifier_hooks()
    assert niveau == "ERREUR" and "pre-push" in texte


def test_doctor_detecte_un_venv_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor, "PY_VENV", tmp_path / "absent" / "python")
    assert doctor.verifier_venv()[0] == "ERREUR"
    assert doctor.verifier_modules()[0] == "ERREUR"


def remplacer_verifications(monkeypatch, niveaux):
    noms = ["verifier_python", "verifier_git", "verifier_venv", "verifier_modules",
            "verifier_semgrep", "verifier_hooks", "verifier_docker"]
    for nom, niveau in zip(noms, niveaux):
        monkeypatch.setattr(doctor, nom, lambda niveau=niveau: (niveau, "x", "correctif"))


def test_doctor_code_0_si_aucune_erreur(monkeypatch):
    remplacer_verifications(monkeypatch, ["OK"] * 6 + ["ATTENTION"])
    assert doctor.main() == 0


def test_doctor_code_2_si_une_erreur(monkeypatch):
    remplacer_verifications(monkeypatch, ["OK"] * 5 + ["ERREUR", "OK"])
    assert doctor.main() == 2


# ---------- démonstration ----------
def test_demo_bilan_conforme(tmp_path):
    seance = demo.Demo(tmp_path, pause=False)
    seance.verifier("commit sain", 0, True)
    seance.verifier("commit dangereux", 1, False)
    assert seance.bilan() == 0


def test_demo_bilan_non_conforme(tmp_path):
    seance = demo.Demo(tmp_path, pause=False)
    seance.verifier("commit dangereux", 0, False)
    assert seance.bilan() == 1


def test_demo_refuse_de_demarrer_sans_environnement(tmp_path, monkeypatch):
    monkeypatch.setattr(demo, "RACINE", tmp_path)
    monkeypatch.setattr("sys.argv", ["demo.py"])
    assert demo.main() == 2
