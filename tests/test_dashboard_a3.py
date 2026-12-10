"""Tests de l'étape A3 : détail, analyse, export CSV, rapport imprimable, mode démonstration."""
import csv
import io
import os
from datetime import datetime

import pytest

from dashboard import app as tableau
from dashboard import demo_data
from pipeline import journal


@pytest.fixture(autouse=True)
def sans_variables_git(monkeypatch):
    for nom in list(os.environ):
        if nom.startswith("GIT_"):
            monkeypatch.delenv(nom)


def evenement(verdict="AUTORISEE", message="ok", auteur="Alice", etapes=None, source="pre-push", branche="main"):
    return {"date": datetime.now().isoformat(timespec="seconds"), "source": source, "projet": "demo",
            "branche": branche, "auteur": auteur, "commit_hash": "abc1234", "message": message,
            "fichiers": ["app/a.py"], "verdict": verdict, "code": 0 if verdict == "AUTORISEE" else 30,
            "etape_bloquante": None, "duree_s": 1.0, "options": {}, "etapes": etapes or [], "trace": "rapports/x",
            "detail": None}


def etape_en_echec(regle="B608", nom="Analyse Bandit"):
    return [{"num": 4, "nom": nom, "statut": "echec", "code": 30, "duree_s": 0.2, "constats": [
        {"fichier": "app/a.py", "ligne": 7, "regle": regle, "description": "requête SQL dangereuse",
         "correctif": "Utiliser une requête paramétrée.", "gravite": ""}]}]


@pytest.fixture
def base(tmp_path):
    chemin = tmp_path / "j.db"
    journal.enregistrer(chemin, evenement("AUTORISEE"))
    journal.enregistrer(chemin, evenement("BLOQUEE", "mauvais", "Bob", etape_en_echec()))
    journal.enregistrer(chemin, evenement("BLOQUEE", "encore", "Bob", etape_en_echec(), branche="dev"))
    journal.enregistrer(chemin, evenement("NON_CONTROLE", "contourné", "Alice"))
    return chemin


@pytest.fixture
def client(base):
    return tableau.create_app(base).test_client()


def test_detail_affiche_constat_et_correctif(client):
    texte = client.get("/evenement/2").get_data(as_text=True)
    assert "B608" in texte and "app/a.py:7" in texte and "Utiliser une requête paramétrée." in texte
    assert "Échec" in texte


def test_detail_inconnu_404(client):
    assert client.get("/evenement/999").status_code == 404
    assert client.get("/evenement/abc").status_code == 404


def test_detail_echappe_le_html(tmp_path):
    chemin = tmp_path / "x.db"
    journal.enregistrer(chemin, evenement("BLOQUEE", "<img src=x onerror=alert(1)>", "<b>Eve</b>", etape_en_echec("<i>r</i>")))
    texte = tableau.create_app(chemin).test_client().get("/evenement/1").get_data(as_text=True)
    assert "<img src=x" not in texte and "<b>Eve</b>" not in texte and "<i>r</i>" not in texte


def test_analyse_regles_et_auteurs(base):
    a = tableau.analyse(base, {"origine": "", "projet": ""})
    assert a["regles"][0] == {"nom": "Analyse Bandit · B608", "nombre": 2, "largeur": 100.0}
    assert a["etapes"][0]["nom"] == "Analyse Bandit"
    bob = next(l for l in a["auteurs"] if l["nom"] == "Bob")
    assert (bob["total"], bob["refuses"], bob["taux"]) == (2, 2, 100.0)
    assert {b["nom"] for b in a["branches"]} == {"main", "dev"}


def test_analyse_graphique_14_jours(base):
    a = tableau.analyse(base, {"origine": "", "projet": ""})
    assert len(a["colonnes"]) == tableau.JOURS_GRAPHIQUE
    assert sum(c["total"] for c in a["colonnes"]) == 4
    assert a["colonnes"][-1]["etiquette"] == datetime.now().strftime("%d/%m")


def test_analyse_base_vide(tmp_path):
    a = tableau.analyse(tmp_path / "v.db", {"origine": "", "projet": ""})
    assert a["regles"] == [] and a["auteurs"] == [] and all(c["total"] == 0 for c in a["colonnes"])


@pytest.mark.parametrize("url", ["/analyse", "/rapport", "/analyse?origine=pre-push", "/rapport?projet=demo"])
def test_pages_ok(client, url):
    assert client.get(url).status_code == 200


def test_pages_filtre_invalide(client):
    assert client.get("/analyse?origine=zz").status_code == 400


def test_rapport_liste_les_refus_seulement(client):
    texte = client.get("/rapport").get_data(as_text=True)
    assert "mauvais" not in texte or "Refusé" in texte
    assert "Livraisons refusées ou contournées (3)" in texte


def test_csv_contenu_et_entetes(client):
    r = client.get("/export.csv")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    assert "attachment" in r.headers["Content-Disposition"]
    lignes = list(csv.reader(io.StringIO(r.get_data(as_text=True).lstrip("\ufeff")), delimiter=";"))
    assert lignes[0][0] == "N°" and len(lignes) == 5


def test_csv_respecte_les_filtres(client):
    lignes = client.get("/export.csv?verdict=refuse").get_data(as_text=True).strip().splitlines()
    assert len(lignes) == 3


@pytest.mark.parametrize("valeur", ["=1+1", "+cmd", "-2", "@SUM(A1)"])
def test_csv_neutralise_les_formules(valeur):
    assert tableau.cellule_csv(valeur).startswith("'")
    assert tableau.cellule_csv("normal") == "normal" and tableau.cellule_csv(None) == ""


def test_csv_injection_dans_message(tmp_path):
    chemin = tmp_path / "x.db"
    journal.enregistrer(chemin, evenement(message="=HYPERLINK(\"http://evil\")"))
    texte = tableau.create_app(chemin).test_client().get("/export.csv").get_data(as_text=True)
    assert "\"'=HYPERLINK" in texte


def test_csp_autorise_uniquement_les_scripts_locaux(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp


# --- mode démonstration ---

def test_demo_genere_une_base_realiste(tmp_path):
    chemin = tmp_path / "demo.db"
    nombre = demo_data.generer(chemin)
    lignes = journal.lister(chemin, 1000)
    assert nombre == len(lignes) > 30
    assert {l["verdict"] for l in lignes} >= {"AUTORISEE", "BLOQUEE", "PARTIEL"}


def test_demo_est_reproductible(tmp_path):
    demo_data.generer(tmp_path / "a.db")
    demo_data.generer(tmp_path / "b.db")
    assert [l["verdict"] for l in journal.lister(tmp_path / "a.db", 1000)] == \
           [l["verdict"] for l in journal.lister(tmp_path / "b.db", 1000)]


def test_demo_ne_touche_pas_au_vrai_journal(tmp_path, monkeypatch):
    from dashboard import __main__ as lanceur
    reel = tmp_path / "securegate.db"
    journal.enregistrer(reel, evenement())
    monkeypatch.setattr(journal, "BASE_PAR_DEFAUT", reel)
    monkeypatch.setattr(lanceur.journal, "BASE_PAR_DEFAUT", reel)
    lance = {}
    monkeypatch.setattr(lanceur, "create_app", lambda chemin, demo=False: type("A", (), {
        "run": lambda self, **k: lance.update(chemin=chemin, demo=demo)})())
    lanceur.main(["--demo"])
    assert lance["demo"] is True and lance["chemin"].name == "demo.db"
    assert len(journal.lister(reel, 10)) == 1


def test_bandeau_demo(base):
    assert "données affichées sont fictives" in tableau.create_app(base, demo=True).test_client().get("/").get_data(as_text=True)
    assert "données affichées sont fictives" not in tableau.create_app(base).test_client().get("/").get_data(as_text=True)
