"""Tests du journal des contrôles (pipeline/journal.py) et de son branchement dans la chaîne."""
import json
import os
import subprocess
from datetime import datetime, timedelta

import pytest

from pipeline import devsecops, journal


@pytest.fixture(autouse=True)
def sans_variables_git(monkeypatch):
    """Depuis un hook Git, les variables GIT_* pointent vers le vrai dépôt : on les retire."""
    for nom in list(os.environ):
        if nom.startswith("GIT_"):
            monkeypatch.delenv(nom)


def git(dossier, *args):
    return subprocess.run(["git", *args], cwd=dossier, capture_output=True, text=True)


def faire_un_commit(dossier, nom_fichier, message):
    (dossier / nom_fichier).write_text(message, encoding="utf-8")
    git(dossier, "add", nom_fichier)
    git(dossier, "commit", "-q", "-m", message)


@pytest.fixture
def depot(tmp_path):
    dossier = tmp_path / "projet"
    dossier.mkdir()
    git(dossier, "init", "-q")
    git(dossier, "config", "user.name", "Test")
    git(dossier, "config", "user.email", "test@example.com")
    faire_un_commit(dossier, "a.txt", "premier")
    return dossier


@pytest.fixture
def base(tmp_path):
    return tmp_path / "rapports" / "securegate.db"


def un_bilan(echec=False):
    etapes = [{"num": n, "nom": "Etape %d" % n, "statut": "ok", "code": 0, "duree_s": 0.5,
               "constats": [], "detail": ""} for n in range(1, 6)]
    if echec:
        etapes[2].update(statut="echec", code=20, detail="boom", constats=[
            {"fichier": "app/config.py", "ligne": 5, "regle": "secret", "description": "d",
             "correctif": "c", "gravite": ""}])
    return {"verdict": "BLOQUEE" if echec else "AUTORISEE", "echecs": ["3/5 Etape 3"] if echec else [],
            "options": {"keep_going": False, "strict": False, "stages": [1, 2, 3, 4, 5]}, "etapes": etapes}


# ---------- contexte Git ----------
def test_contexte_git_dans_un_depot(depot):
    contexte = journal.contexte_git(depot)
    assert contexte["message"] == "premier" and contexte["auteur"] == "Test"
    assert contexte["commit"] and contexte["branche"]


def test_contexte_git_hors_depot(tmp_path):
    contexte = journal.contexte_git(tmp_path)
    assert contexte["branche"] is None and contexte["commit"] is None and contexte["message"] is None


# ---------- construction d'un événement ----------
def test_evenement_pre_commit_garde_les_fichiers_et_attend_le_commit(depot):
    (depot / "b.txt").write_text("b", encoding="utf-8")
    git(depot, "add", "b.txt")
    evenement = journal.construire_evenement("pre-commit", depot, datetime.now(), 0, un_bilan(), "rapports/x")
    assert evenement["fichiers"] == ["b.txt"]
    assert evenement["commit_hash"] is None and evenement["message"] is None


def test_evenement_pre_push_connait_le_commit(depot):
    evenement = journal.construire_evenement("pre-push", depot, datetime.now(), 0, un_bilan(), "rapports/x")
    assert evenement["message"] == "premier" and evenement["commit_hash"]
    assert evenement["projet"] == "projet" and evenement["duree_s"] == 2.5


def test_evenement_refuse_garde_l_etape_bloquante_et_les_constats(depot):
    evenement = journal.construire_evenement("manuel", depot, datetime.now(), 20, un_bilan(echec=True), "t")
    assert evenement["etape_bloquante"] == "3/5 Etape 3"
    assert evenement["etapes"][2]["constats"][0]["fichier"] == "app/config.py"
    assert evenement["etapes"][2]["detail"] == "boom"


# ---------- enregistrement ----------
def test_enregistrer_puis_lister(depot, base):
    evenement = journal.construire_evenement("docker", depot, datetime.now(), 20, un_bilan(echec=True), "t")
    numero = journal.enregistrer(base, evenement)
    ligne = journal.lister(base)[0]
    assert ligne["id"] == numero and ligne["source"] == "docker" and ligne["code"] == 20
    assert json.loads(ligne["etapes"])[2]["statut"] == "echec"


def test_lister_trie_du_plus_recent_au_plus_ancien(depot, base):
    for source in ("manuel", "pre-push"):
        journal.enregistrer(base, journal.construire_evenement(source, depot, datetime.now(), 0, un_bilan(), "t"))
    assert [ligne["source"] for ligne in journal.lister(base)] == ["pre-push", "manuel"]


# ---------- liaison commit <-> contrôle (hook post-commit) ----------
def evenement_pre_commit(depot, code=0, age=timedelta(0)):
    evenement = journal.construire_evenement("pre-commit", depot, datetime.now() - age, code, un_bilan(), "t")
    evenement["branche"] = journal.contexte_git(depot)["branche"]
    return evenement


def test_post_commit_relie_le_commit_au_controle(depot, base):
    numero = journal.enregistrer(base, evenement_pre_commit(depot))
    faire_un_commit(depot, "b.txt", "second")
    assert journal.lier_commit(base, depot) == numero
    ligne = journal.lister(base)[0]
    assert ligne["message"] == "second" and ligne["commit_hash"]
    assert len(journal.lister(base)) == 1


def test_commit_sans_controle_est_signale(depot, base):
    faire_un_commit(depot, "b.txt", "second")
    journal.lier_commit(base, depot)
    ligne = journal.lister(base)[0]
    assert ligne["verdict"] == "NON_CONTROLE" and ligne["message"] == "second"
    assert "--no-verify" in ligne["detail"]


def test_un_controle_refuse_ne_justifie_pas_un_commit(depot, base):
    journal.enregistrer(base, evenement_pre_commit(depot, code=20))
    faire_un_commit(depot, "b.txt", "second")
    journal.lier_commit(base, depot)
    assert journal.lister(base)[0]["verdict"] == "NON_CONTROLE"


def test_un_controle_trop_ancien_ne_justifie_pas_un_commit(depot, base):
    journal.enregistrer(base, evenement_pre_commit(depot, age=timedelta(hours=2)))
    faire_un_commit(depot, "b.txt", "second")
    journal.lier_commit(base, depot)
    assert journal.lister(base)[0]["verdict"] == "NON_CONTROLE"


# ---------- affichage en ligne de commande ----------
def test_afficher_journal_vide(capsys):
    journal.afficher([])
    assert "Journal vide" in capsys.readouterr().out


def test_afficher_une_ligne(depot, base, capsys):
    journal.enregistrer(base, journal.construire_evenement("manuel", depot, datetime.now(), 0, un_bilan(), "t"))
    journal.afficher(journal.lister(base))
    sortie = capsys.readouterr().out
    assert "manuel" in sortie and "AUTORISEE" in sortie


def test_commande_lister(depot, base, monkeypatch, capsys):
    monkeypatch.setattr(journal, "BASE_PAR_DEFAUT", base)
    assert journal.main(["lister"]) == 0
    assert "Journal vide" in capsys.readouterr().out


# ---------- branchement dans la chaîne ----------
@pytest.fixture
def fausse_chaine(monkeypatch, tmp_path):
    monkeypatch.setattr(devsecops, "DOSSIER_RAPPORTS", tmp_path / "rapports")
    monkeypatch.setattr(devsecops, "etapes", lambda: [
        {"num": n, "nom": "Etape %d" % n, "code": 10 * n} for n in range(1, 6)])
    monkeypatch.setattr(devsecops, "executer", lambda etape: (
        {"statut": "echec", "constats": [], "detail": "boom"} if etape["num"] == 4
        else {"statut": "ok", "constats": [], "detail": ""}))
    return tmp_path / "rapports" / "securegate.db"


def test_la_chaine_enregistre_son_evenement(fausse_chaine):
    assert devsecops.main(["--source", "docker"]) == 40
    ligne = journal.lister(fausse_chaine)[0]
    assert ligne["source"] == "docker" and ligne["verdict"] == "BLOQUEE" and ligne["code"] == 40


def test_source_par_defaut_manuel(fausse_chaine):
    devsecops.main([])
    assert journal.lister(fausse_chaine)[0]["source"] == "manuel"


def test_source_inconnue_donne_le_code_64(fausse_chaine):
    with pytest.raises(SystemExit) as sortie:
        devsecops.main(["--source", "inconnue"])
    assert sortie.value.code == 64


def test_une_panne_du_journal_ne_change_pas_le_verdict(fausse_chaine, monkeypatch, capsys):
    def panne(*args):
        raise OSError("disque plein")

    monkeypatch.setattr(journal, "enregistrer", panne)
    assert devsecops.main([]) == 40
    assert "non enregistré" in capsys.readouterr().out


def test_premier_commit_d_un_depot_neuf_est_relie_a_son_controle(tmp_path):
    """Avant le premier commit, la branche existe déjà : il ne doit pas apparaître « sans contrôle »."""
    depot, base = tmp_path / "neuf", tmp_path / "j.db"
    depot.mkdir()
    env = {c: v for c, v in os.environ.items() if not c.startswith("GIT_")}
    for commande in (["init", "-q", "-b", "main"], ["config", "user.name", "t"], ["config", "user.email", "t@t"]):
        subprocess.run(["git", *commande], cwd=depot, env=env, check=True)
    assert journal.contexte_git(depot)["branche"] == "main"
    bilan = {"verdict": "PARTIEL", "echecs": [], "options": {}, "etapes": []}
    numero = journal.enregistrer(base, journal.construire_evenement("pre-commit", depot, datetime.now(), 0, bilan, "trace"))
    subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "premier"], cwd=depot, env=env, check=True)
    assert journal.lier_commit(base, depot) == numero
    assert [l["verdict"] for l in journal.lister(base)] == ["PARTIEL"]
