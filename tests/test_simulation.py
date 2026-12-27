"""Tests de la simulation client : chaque faute est arrêtée au bon endroit, et le projet du client reste indépendant."""
import json
import os
import socket
import subprocess
from pathlib import Path

import pytest

from pipeline import devsecops
from scripts import simulation

RACINE = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def isole(tmp_path, monkeypatch):
    for nom in [n for n in os.environ if n.startswith("GIT_")]:
        monkeypatch.delenv(nom)
    for nom in ("CIBLE", "CONFIG", "DOSSIER_RAPPORTS"):
        monkeypatch.setattr(devsecops, nom, getattr(devsecops, nom))
    monkeypatch.setattr(devsecops, "DOSSIER_RAPPORTS", tmp_path / "rapports")
    monkeypatch.chdir(tmp_path)


def projet_client(tmp_path):
    cible = tmp_path / "suivi-colis"
    simulation.copier_projet(cible)
    (cible / "securegate.json").write_text(json.dumps({"version": 1, "nom": "suivi-colis", "sources": ["suivi"]}))
    simulation.regler(cible)
    return cible


def controler(cible, *options):
    devsecops.CIBLE, devsecops.CONFIG = devsecops.RACINE, None
    return devsecops.main(["--cible", str(cible), *options])


def test_le_projet_du_client_est_sain(tmp_path, capsys):
    assert controler(projet_client(tmp_path)) == 0
    sortie = capsys.readouterr().out
    assert "LIVRAISON AUTORISÉE" in sortie and "avertissement" not in sortie and "NON APPLICABLE" not in sortie


@pytest.mark.parametrize("nom", [n for n, s in simulation.SCENES.items() if s["etape"]])
def test_chaque_faute_est_refusee_par_la_bonne_etape_puis_corrigee(tmp_path, nom):
    cible, attendu = projet_client(tmp_path), simulation.SCENES[nom]["code"]
    etapes = {10: "1", 20: "3", 30: "3-4", 40: "3-5"}[attendu]  # les étapes utiles seulement : la suite doit rester rapide
    simulation.ecrire_scene(nom, "faute", cible)
    assert controler(cible, "--stages", etapes) == attendu
    simulation.ecrire_scene(nom, "correction", cible)
    assert controler(cible, "--stages", etapes) == 0


def test_la_bibliotheque_au_nom_piege_est_nommee(tmp_path, capsys):
    cible = projet_client(tmp_path)
    simulation.ecrire_scene("partenaire", "faute", cible)
    assert controler(cible, "--stages", "5") == 40
    assert "« reqeusts » ressemble à « requests »" in capsys.readouterr().out


def test_les_corrections_ne_se_marchent_pas_dessus(tmp_path):
    """Toutes les branches sont fusionnées dans main : aucun fichier ne doit être écrit par deux scènes."""
    vus = []
    for nom in simulation.SCENES:
        vus += simulation.ecrire_scene(nom, "correction", tmp_path / "tout")
    assert len(vus) == len(set(vus))


def test_preparer_cree_un_depot_independant_et_ne_touche_pas_a_l_existant(tmp_path, capsys, monkeypatch):
    if not (RACINE / ".git").exists():
        pytest.skip("pas de dépôt Git ici (image Docker)")
    cible = tmp_path / "client"
    assert simulation.main(["preparer", str(cible)]) == 0
    haut = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=cible, capture_output=True, text=True).stdout.strip()
    assert Path(haut).resolve() == cible.resolve()
    assert json.loads((cible / "securegate.json").read_text())["tests"]["couverture_min"] == 80
    assert (cible / ".git" / "hooks" / "pre-commit").exists() and (cible / ".gitignore").exists()
    assert simulation.main(["preparer", str(cible)]) == 64
    assert simulation.main(["preparer", str(RACINE / "examples" / "nouveau")]) == 64
    assert not (RACINE / "examples" / "nouveau").exists()
    assert simulation.main(["faute", "notifications", str(cible)]) == 0
    assert "api_key" in (cible / "suivi" / "notifications.py").read_text(encoding="utf-8")
    assert simulation.main(["corriger", "notifications", str(cible)]) == 0
    assert "api_key" not in (cible / "suivi" / "notifications.py").read_text(encoding="utf-8")


def test_jouer_refuse_d_effacer_un_dossier_qui_n_est_pas_a_lui(tmp_path):
    precieux = tmp_path / "precieux"
    precieux.mkdir()
    (precieux / "memoire.docx").write_text("important")
    assert simulation.main(["jouer", "--dossier", str(precieux), "--recommencer"]) == 64
    assert (precieux / "memoire.docx").read_text() == "important"


def test_jouer_refuse_un_port_deja_utilise(tmp_path):
    with socket.socket() as occupe:
        occupe.bind(("127.0.0.1", 0))
        occupe.listen()
        port = occupe.getsockname()[1]
        assert simulation.main(["jouer", "--dossier", str(tmp_path / "s"), "--port", str(port)]) == 64
    assert not (tmp_path / "s").exists()


def test_faute_et_lister_guident_l_utilisateur(tmp_path, capsys):
    assert simulation.main(["lister"]) == 0
    sortie = capsys.readouterr().out
    assert all(nom in sortie for nom in simulation.SCENES)
    assert simulation.main(["faute", "tarif", str(tmp_path)]) == 64
    assert simulation.main(["faute", "horaires", str(projet_client(tmp_path))]) == 64


@pytest.mark.skipif(not (os.environ.get("CI") or os.environ.get("SECUREGATE_TESTS_LONGS")),
                    reason="test long (30 s) : lancé par GitHub Actions, ou avec SECUREGATE_TESTS_LONGS=1")
def test_simulation_complete_sur_les_vrais_hooks(tmp_path, monkeypatch, capfd):
    """Une histoire courte de bout en bout : vrais clones, vrais hooks, vrai serveur central, un tricheur."""
    monkeypatch.setattr(simulation, "SCENES", {"sauvegarde": simulation.SCENES["sauvegarde"]})
    with socket.socket() as sonde:
        sonde.bind(("127.0.0.1", 0))
        port = sonde.getsockname()[1]
    dossier = tmp_path / "simu"
    assert simulation.main(["jouer", "--dossier", str(dossier), "--port", str(port), "--sans-attente"]) == 0
    sortie = capfd.readouterr().out
    assert "NON CONFORME" not in sortie and "8/8 vérifications conformes" in sortie
    lignes = {l["nom"]: l for l in simulation.central.machines(dossier / "serveur-central" / "central.db")}
    assert lignes["Omar"]["sans_controle"] == 1 and lignes[simulation.CHEF]["sans_controle"] == 0
    assert lignes[simulation.ROBOT]["refuses"] == 1
    assert not simulation.port_occupe(port)  # le serveur démarré par la simulation est bien arrêté
