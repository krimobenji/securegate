"""Tests de la démo en direct : le serveur Git refuse ce que le poste a laissé passer, et rien d'extérieur n'est effacé."""
import os
import socket
import subprocess

import pytest

from pipeline import journal
from scripts import live, simulation

FAUX_MOT_DE_PASSE = 'password = "' + "azerty-" + 'admin-2024"\n'


@pytest.fixture(autouse=True)
def isole(tmp_path, monkeypatch):
    for nom in [n for n in os.environ if n.startswith("GIT_")]:
        monkeypatch.delenv(nom)
    monkeypatch.setattr(live, "DOSSIER", tmp_path / "live")
    monkeypatch.chdir(tmp_path)


def port_libre():
    with socket.socket() as sonde:
        sonde.bind(("127.0.0.1", 0))
        return sonde.getsockname()[1]


@pytest.fixture
def poste(tmp_path, monkeypatch):
    """Un clone sans hooks locaux : seul le serveur peut refuser, comme avec --no-verify."""
    port = port_libre()
    live.creer_dossier(port)
    live.ecrire_prive(live.DOSSIER / "reglages.json", {"port": port})
    projet = live.DOSSIER / "postes" / "omar" / live.PROJET
    live.preparer_projet_du_chef(projet)
    (projet / "securegate.json").write_text('{"version": 1, "nom": "suivi-colis", "sources": ["suivi"]}')
    simulation.regler(projet)
    for cle, valeur in (("user.name", "Omar"), ("user.email", "omar@example.org"), ("push.default", "current")):
        live.git(projet, "config", cle, valeur)
    live.git(projet, "add", "-A")
    live.git(projet, "commit", "-q", "-m", "départ")
    live.git(live.depot(), "fetch", "-q", str(projet), "main:main")  # point de départ, sans passer par le contrôle
    live.git(projet, "fetch", "-q", "origin")
    monkeypatch.chdir(projet)
    return projet


def commiter(projet, message):
    live.git(projet, "add", "-A")
    live.git(projet, "commit", "-q", "--no-verify", "-m", message)


def pousser(projet, *args):
    return subprocess.run(["git", "push", "--no-verify", *args], cwd=projet, capture_output=True, text=True)


def branches_du_serveur():
    return live.git(live.depot(), "for-each-ref", "--format=%(refname:short)", "refs/heads").split()


def test_le_serveur_refuse_un_secret_pousse_avec_no_verify(poste):
    live.git(poste, "switch", "-q", "-c", "omar/essai")
    (poste / "suivi" / "essai.py").write_text(FAUX_MOT_DE_PASSE)
    commiter(poste, "essai")
    r = pousser(poste)
    assert r.returncode != 0 and "suivi/essai.py (ligne 1)" in r.stderr and "PUSH REFUSÉ par le serveur" in r.stderr
    assert branches_du_serveur() == ["main"]
    ligne = journal.lister(live.DOSSIER / "serveur-git" / "poste" / "rapports" / "securegate.db", 1)[0]
    assert (ligne["source"], ligne["code"], ligne["auteur"], ligne["branche"]) == ("serveur", 20, "Omar", "omar/essai")


def test_le_serveur_refuse_un_secret_reste_dans_l_historique(poste):
    live.git(poste, "switch", "-q", "-c", "omar/essai")
    (poste / "suivi" / "essai.py").write_text(FAUX_MOT_DE_PASSE)
    commiter(poste, "avec secret")
    (poste / "suivi" / "essai.py").unlink()
    commiter(poste, "secret effacé")
    r = pousser(poste)
    assert r.returncode != 0 and "de l'historique contient un secret" in r.stderr
    assert branches_du_serveur() == ["main"]


def test_main_ne_peut_pas_etre_supprimee_mais_une_branche_oui(poste):
    live.git(live.depot(), "config", "receive.denyDeleteCurrent", "ignore")
    live.git(live.depot(), "branch", "vieille", "main")
    assert "ne peut pas être supprimée" in pousser(poste, "origin", ":main").stderr
    assert pousser(poste, "origin", ":vieille").returncode == 0
    assert branches_du_serveur() == ["main"]


@pytest.mark.skipif(not (os.environ.get("CI") or os.environ.get("SECUREGATE_TESTS_LONGS")), reason="test long")
def test_le_serveur_accepte_un_travail_propre(poste):
    live.git(poste, "switch", "-q", "-c", "omar/horaires")
    simulation.ecrire_scene("horaires", "correction", poste)
    commiter(poste, "propre")
    r = pousser(poste)
    assert r.returncode == 0, r.stderr
    assert "LIVRAISON AUTORISÉE" in r.stderr and "omar/horaires" in branches_du_serveur()


def test_une_tache_cree_la_branche_ecrit_la_faute_et_propose_la_bonne_correction(poste, monkeypatch, capfd):
    monkeypatch.setenv("SECUREGATE_POSTE", "omar")
    assert live.main(["tache", "sauvegarde"]) == 0
    assert live.git(poste, "symbolic-ref", "--short", "HEAD") == "omar/sauvegarde"
    assert "--no-verify" in capfd.readouterr().out
    assert live.main(["tache", "recherche"]) == 64  # travail non commité : rien n'est écrasé
    assert "non commité" in capfd.readouterr().out
    assert live.main(["corriger", "sauvegarde"]) == 0
    assert "--amend" not in capfd.readouterr().out  # la faute n'a jamais été commitée
    commiter(poste, simulation.SCENES["sauvegarde"]["message"])
    assert live.main(["corriger", "sauvegarde"]) == 0
    assert "git commit --amend --no-edit" in capfd.readouterr().out


def test_demarrer_ne_touche_pas_a_un_dossier_inconnu(capsys):
    live.DOSSIER.mkdir()
    (live.DOSSIER / "these.txt").write_text("important")
    assert live.main(["demarrer", "--port", str(port_libre()), "--recommencer"]) == 64
    assert (live.DOSSIER / "these.txt").read_text() == "important" and "je n'y touche pas" in capsys.readouterr().out


def test_recommencer_refuse_d_effacer_une_demo_qui_tourne(poste, capsys):
    with socket.socket() as serveur:
        serveur.bind(("127.0.0.1", live.reglages()["port"]))
        serveur.listen()
        assert live.main(["demarrer", "--port", str(port_libre()), "--recommencer"]) == 64
    assert "tourne déjà" in capsys.readouterr().out and poste.is_dir()


def test_un_poste_demande_un_serveur_lance_et_un_prenom_simple(poste, capsys):
    assert live.main(["poste", "Salma"]) == 64
    assert "le serveur est arrêté" in capsys.readouterr().out
    assert live.main(["poste", "$(rm -rf x)"]) == 64
    assert "prénom simple" in capsys.readouterr().out
    assert live.identifiant("Salma El Fassi") == "salma-el-fassi" and live.identifiant("Zoé") == "zoe"


def test_les_outils_refusent_un_autre_dossier(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "securegate.json").write_text("{}")
    for commande in (["tache", "recherche"], ["corriger", "recherche"], ["fusionner"]):
        assert live.main(commande) == 64
    assert not (tmp_path / "suivi").exists() and "placez-vous" in capsys.readouterr().out


def test_le_fil_en_direct_n_affiche_que_les_nouveaux_controles(capsys, monkeypatch):
    ancien = {"id": 1, "date": "27/12/2026 10:00:00", "classe": "ok", "verdict": "Accepté", "origine": "Commit", "auteur": "Omar",
              "emetteur": "Omar", "probleme": "", "message": "ancien", "branche": "main"}
    nouveau = dict(ancien, id=2, classe="ko", verdict="Refusé", probleme="secret trouvé")
    reponses = iter([[ancien], [nouveau, ancien], [nouveau, ancien]])
    monkeypatch.setattr(live.tableau, "evenements", lambda *_: next(reponses))
    monkeypatch.setattr(live.time, "sleep", lambda _: None)

    class Serveur:
        @staticmethod
        def poll():
            return None
    live.suivre(Serveur, tours=2)
    sortie = capsys.readouterr().out
    assert sortie.count("secret trouvé") == 1 and "ancien" not in sortie
