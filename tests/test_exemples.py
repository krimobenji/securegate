"""Tests de l'étape B2 : les deux projets d'exemple se comportent comme annoncé."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent
EXEMPLES = RACINE / "examples"
CLI = RACINE / "pipeline" / "cli.py"


@pytest.fixture(autouse=True)
def environnement_propre(monkeypatch, tmp_path):
    for nom in list(os.environ):
        if nom.startswith("GIT_"):
            monkeypatch.delenv(nom)
    monkeypatch.setenv("SECUREGATE_CONFIG", str(tmp_path / "client.json"))
    monkeypatch.setenv("SECUREGATE_URL", "")


def copie_git(nom, tmp_path):
    cible = tmp_path / nom
    shutil.copytree(EXEMPLES / nom, cible, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
    for commande in (["init", "-q"], ["add", "-A"],
                     ["-c", "user.email=a@b.c", "-c", "user.name=t", "commit", "-qm", "init"]):
        subprocess.run(["git", *commande], cwd=cible, check=True, capture_output=True)
    return cible


def controle(cible):
    return subprocess.run([sys.executable, str(CLI), "check"], cwd=cible, capture_output=True, text=True, timeout=300)


def test_les_exemples_existent_avec_leur_configuration():
    for nom in ("projet-sain", "projet-defauts"):
        assert (EXEMPLES / nom / "securegate.json").is_file()
        assert (EXEMPLES / nom / "README.md").is_file()


def test_projet_sain_est_autorise(tmp_path):
    r = controle(copie_git("projet-sain", tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "LIVRAISON AUTORISÉE" in r.stdout


def test_projet_defauts_bloque_sur_le_secret_puis_sur_bandit(tmp_path):
    cible = copie_git("projet-defauts", tmp_path)
    r = controle(cible)
    assert r.returncode == 20, r.stdout
    assert "LIVRAISON BLOQUÉE" in r.stdout and "mot-de-passe-en-clair" in r.stdout
    source = cible / "src" / "annuaire" / "contacts.py"
    source.write_text("".join(l for l in source.read_text().splitlines(True) if not l.startswith("admin_password")))
    r = controle(cible)
    assert r.returncode == 30, r.stdout
    assert "B608" in r.stdout
