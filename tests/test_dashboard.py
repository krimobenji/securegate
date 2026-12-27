"""Tests du tableau de bord (dashboard/) et de l'enregistrement des contrôles Docker."""
import json
import os
import stat
import sys
from datetime import datetime

import pytest

from dashboard import app as tableau
from pipeline import journal

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "scripts"))
import docker_pipeline  # noqa: E402


@pytest.fixture(autouse=True)
def sans_variables_git(monkeypatch):
    for nom in list(os.environ):
        if nom.startswith("GIT_"):
            monkeypatch.delenv(nom)


def evenement(source="pre-commit", verdict="AUTORISEE", code=0, message="ok", projet="demo", etapes=None, detail=None):
    return {"date": datetime.now().isoformat(timespec="seconds"), "source": source, "projet": projet,
            "branche": "main", "auteur": "Alice", "commit_hash": "abc1234", "message": message, "fichiers": [],
            "verdict": verdict, "code": code, "etape_bloquante": None, "duree_s": 1.0, "options": {},
            "etapes": etapes or [], "trace": "rapports/x", "detail": detail}


@pytest.fixture
def base(tmp_path):
    chemin = tmp_path / "j.db"
    journal.enregistrer(chemin, evenement("pre-commit", "AUTORISEE"))
    journal.enregistrer(chemin, evenement("pre-push", "BLOQUEE", 30, "mauvais", etapes=[
        {"nom": "Analyse Bandit", "statut": "echec", "constats": [
            {"fichier": "app/a.py", "ligne": 7, "regle": "B324"}, {"fichier": "app/b.py", "ligne": 0, "regle": "B105"}]}]))
    journal.enregistrer(chemin, evenement("pre-commit", "NON_CONTROLE", None, "contourné", detail="--no-verify"))
    journal.enregistrer(chemin, evenement("docker", "AUTORISEE", projet="autre"))
    return chemin


@pytest.fixture
def client(base):
    return tableau.create_app(base).test_client()


def test_hote_local_uniquement():
    assert tableau.HOTE == "127.0.0.1"


def test_page_accueil(client):
    r = client.get("/")
    assert r.status_code == 200
    texte = r.get_data(as_text=True)
    assert "Taux de refus" in texte and "mauvais" in texte and "Docker" in texte
    assert "Analyse Bandit : app/a.py:7, règle B324 (+1 autre)" in texte


def test_statistiques_api(client):
    d = client.get("/api/stats").get_json()
    assert (d["total"], d["acceptes"], d["refuses"], d["sans_controle"]) == (4, 2, 1, 1)
    assert d["taux_refus"] == 33.3


def test_filtres(client):
    assert len(client.get("/api/evenements?origine=docker").get_json()) == 1
    assert len(client.get("/api/evenements?verdict=refuse").get_json()) == 1
    assert len(client.get("/api/evenements?verdict=accepte").get_json()) == 2
    assert len(client.get("/api/evenements?projet=autre").get_json()) == 1
    assert len(client.get("/api/evenements?n=2").get_json()) == 2


@pytest.mark.parametrize("url", ["/?origine=xx", "/?verdict=xx", "/api/evenements?n=abc"])
def test_parametres_invalides(client, url):
    assert client.get(url).status_code == 400


def test_page_vide(tmp_path):
    texte = tableau.create_app(tmp_path / "vide.db").test_client().get("/").get_data(as_text=True)
    assert "Aucun contrôle" in texte


def test_xss_echappe(tmp_path):
    chemin = tmp_path / "x.db"
    journal.enregistrer(chemin, evenement(message="<script>alert(1)</script>"))
    texte = tableau.create_app(chemin).test_client().get("/").get_data(as_text=True)
    assert "<script>alert(1)" not in texte and "&lt;script&gt;" in texte


def test_entetes_de_securite(client):
    h = client.get("/").headers
    assert "default-src 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"


def test_pause_retire_le_rafraichissement(client):
    assert 'http-equiv="refresh"' in client.get("/").get_data(as_text=True)
    assert 'http-equiv="refresh"' not in client.get("/?auto=0").get_data(as_text=True)


def test_page_en_direct_sans_rechargement(client):
    for page in ("/", "/analyse", "/owasp", "/machines"):
        texte = client.get(page).get_data(as_text=True)
        assert "direct.js" in texte and "data-direct=" in texte, page
    assert "direct.js" not in client.get("/?auto=0").get_data(as_text=True)
    assert "direct.js" not in client.get("/rapport").get_data(as_text=True)
    assert "connect-src 'self'" in client.get("/").headers["Content-Security-Policy"]


# --- enregistrement des contrôles Docker ---

def test_extraire_evenement():
    ev = evenement("docker")
    sortie = "ligne 1\n" + journal.MARQUEUR + json.dumps(ev) + "\nligne 2\n"
    trouve, reste = docker_pipeline.extraire_evenement(sortie)
    assert trouve["verdict"] == "AUTORISEE" and journal.MARQUEUR not in reste and "ligne 2" in reste


def test_marqueur_illisible_ignore():
    trouve, _ = docker_pipeline.extraire_evenement(journal.MARQUEUR + "{pas du json\n")
    assert trouve is None


def faux_docker(tmp_path, monkeypatch, build=0, run=0, ev=None):
    marqueur = (journal.MARQUEUR + json.dumps(ev)) if ev else ""
    script = tmp_path / "bin" / "docker"
    script.parent.mkdir()
    script.write_text('#!/bin/sh\nif [ "$2" = build ]; then exit %d; fi\necho "contrôle"\necho \'%s\'\nexit %d\n'
                      % (build, marqueur, run))
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", str(script.parent) + os.pathsep + os.environ["PATH"])


@pytest.fixture
def racine_factice(tmp_path, monkeypatch):
    racine = tmp_path / "monprojet"
    racine.mkdir()
    monkeypatch.setattr(docker_pipeline, "RACINE", racine)
    return racine


def test_docker_evenement_enregistre(tmp_path, monkeypatch, racine_factice, capsys):
    faux_docker(tmp_path, monkeypatch, run=10, ev=evenement("docker", "BLOQUEE", 10, projet="conteneur"))
    assert docker_pipeline.main() == 10
    (racine_factice / "rapports").mkdir(exist_ok=True)
    lignes = journal.lister(racine_factice / "rapports" / "securegate.db", 5)
    assert len(lignes) == 1 and lignes[0]["source"] == "docker" and lignes[0]["projet"] == "monprojet"
    assert journal.MARQUEUR not in capsys.readouterr().out


def test_docker_build_echoue(tmp_path, monkeypatch, racine_factice):
    faux_docker(tmp_path, monkeypatch, build=1)
    assert docker_pipeline.main() == 2
    assert not (racine_factice / "rapports" / "securegate.db").exists()


def test_docker_absent(monkeypatch, racine_factice):
    monkeypatch.setenv("PATH", "/nonexistent")
    assert docker_pipeline.main() == 2


def test_emission_du_marqueur(tmp_path, monkeypatch, capsys):
    from pipeline import devsecops
    monkeypatch.setenv("SECUREGATE_EMIT_EVENT", "1")
    monkeypatch.setattr(devsecops, "DOSSIER_RAPPORTS", tmp_path)
    monkeypatch.setattr(devsecops, "lancer_chaine", lambda *a, **k: (0, []))
    monkeypatch.setattr(devsecops, "creer_dossier", lambda d: tmp_path)
    monkeypatch.setattr(devsecops, "chemin_relatif", lambda d: "trace")
    for nom in ("ecrire_rapport", "ecrire_junit", "ajouter_historique"):
        monkeypatch.setattr(devsecops, nom, lambda *a, **k: None)
    monkeypatch.setattr(devsecops.journal, "construire_evenement", lambda *a, **k: evenement("docker"))
    assert devsecops.main(["--source", "docker"]) == 0
    assert journal.MARQUEUR in capsys.readouterr().out


def test_pas_de_marqueur_sans_variable(tmp_path, monkeypatch, capsys):
    from pipeline import devsecops
    monkeypatch.delenv("SECUREGATE_EMIT_EVENT", raising=False)
    monkeypatch.setattr(devsecops, "DOSSIER_RAPPORTS", tmp_path)
    monkeypatch.setattr(devsecops, "lancer_chaine", lambda *a, **k: (0, []))
    monkeypatch.setattr(devsecops, "creer_dossier", lambda d: tmp_path)
    monkeypatch.setattr(devsecops, "chemin_relatif", lambda d: "trace")
    for nom in ("ecrire_rapport", "ecrire_junit", "ajouter_historique"):
        monkeypatch.setattr(devsecops, nom, lambda *a, **k: None)
    monkeypatch.setattr(devsecops.journal, "construire_evenement", lambda *a, **k: evenement("docker"))
    devsecops.main([])
    assert journal.MARQUEUR not in capsys.readouterr().out
