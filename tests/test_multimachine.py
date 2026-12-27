"""Tests du mode multi-machines : jetons, réception sécurisée, envoi hors ligne, état des machines."""
import json
import os
import sqlite3
import stat
import threading
from datetime import datetime, timedelta

import pytest
from werkzeug.serving import make_server

from dashboard import __main__ as lanceur
from dashboard import app as tableau
from dashboard import central
from pipeline import journal, synchro


@pytest.fixture(autouse=True)
def sans_variables_git(monkeypatch):
    for nom in list(os.environ):
        if nom.startswith("GIT_"):
            monkeypatch.delenv(nom)


def evenement(verdict="AUTORISEE", projet="boutique", source="pre-push", auteur="Sara", **extra):
    ev = {"date": datetime.now().isoformat(timespec="seconds"), "source": source, "projet": projet, "branche": "main",
          "auteur": auteur, "commit_hash": "abc1234", "message": "ok", "fichiers": [], "verdict": verdict,
          "code": 0, "etape_bloquante": None, "duree_s": 1.0, "options": {}, "etapes": [], "trace": "x", "detail": None}
    ev.update(extra)
    return ev


@pytest.fixture
def serveur(tmp_path):
    """Un vrai serveur HTTP local, avec deux jetons."""
    chemin = tmp_path / "central.db"
    jetons = {"Sara K.": central.creer_jeton(chemin, "Sara K."), "Youssef M.": central.creer_jeton(chemin, "Youssef M.")}
    http = make_server("127.0.0.1", 0, tableau.create_app(chemin), threaded=True)
    fil = threading.Thread(target=http.serve_forever, daemon=True)
    fil.start()
    yield {"url": "http://127.0.0.1:%d" % http.server_port, "chemin": chemin, "jetons": jetons}
    http.shutdown()
    fil.join(timeout=5)


def config(serveur, nom="Sara K."):
    return {"url": serveur["url"], "token": serveur["jetons"][nom]}


# --- jetons ---------------------------------------------------------------

def test_jeton_stocke_sous_forme_d_empreinte(tmp_path):
    chemin = tmp_path / "c.db"
    jeton = central.creer_jeton(chemin, "Sara")
    assert jeton.startswith("sg_") and len(jeton) > 40
    with sqlite3.connect(str(chemin)) as base:
        contenu = " ".join(str(v) for ligne in base.execute("SELECT * FROM jetons") for v in ligne)
    assert jeton not in contenu


def test_jeton_nom_invalide(tmp_path):
    with pytest.raises(ValueError):
        central.creer_jeton(tmp_path / "c.db", "   ")


def test_authentification_et_revocation(tmp_path):
    chemin = tmp_path / "c.db"
    jeton = central.creer_jeton(chemin, "Sara")
    assert central.authentifier(chemin, "Bearer " + jeton)["nom"] == "Sara"
    for faux in (None, "", jeton, "Bearer ", "Bearer sg_inconnu", "Basic abc"):
        assert central.authentifier(chemin, faux) is None
    assert central.revoquer_jeton(chemin, 1) is True
    assert central.authentifier(chemin, "Bearer " + jeton) is None
    assert central.revoquer_jeton(chemin, 1) is False


# --- réception ------------------------------------------------------------

def post(client, jeton, corps):
    return client.post("/api/ingest", json=corps, headers={"Authorization": "Bearer " + jeton} if jeton else {})


@pytest.fixture
def client_central(tmp_path):
    chemin = tmp_path / "c.db"
    jetons = {"sara": central.creer_jeton(chemin, "Sara K."), "youssef": central.creer_jeton(chemin, "Youssef M.")}
    return tableau.create_app(chemin).test_client(), jetons, chemin


def lot(*evenements):
    return {"evenements": [dict(e, uid=e.get("uid") or os.urandom(16).hex()) for e in evenements]}


def test_ingest_refuse_sans_jeton(client_central):
    client, _, _ = client_central
    assert post(client, None, lot(evenement())).status_code == 401
    assert post(client, "sg_faux", lot(evenement())).status_code == 401


def test_ingest_accepte_et_marque_l_emetteur(client_central):
    client, jetons, chemin = client_central
    reponse = post(client, jetons["sara"], lot(evenement(auteur="Quelqu'un d'autre")))
    assert len(reponse.get_json()["acceptes"]) == 1
    ligne = journal.lister(chemin, 1)[0]
    assert ligne["emetteur"] == "Sara K." and ligne["auteur"] == "Quelqu'un d'autre"  # l'émetteur vient du jeton


def test_ingest_idempotent(client_central):
    client, jetons, chemin = client_central
    corps = lot(evenement())
    post(client, jetons["sara"], corps)
    post(client, jetons["sara"], corps)
    assert len(journal.lister(chemin, 10)) == 1


def test_ingest_met_a_jour_le_commit(client_central):
    client, jetons, chemin = client_central
    corps = lot(evenement(source="pre-commit", commit_hash=None, message=None))
    post(client, jetons["sara"], corps)
    corps["evenements"][0].update(commit_hash="def5678", message="feat: x")
    post(client, jetons["sara"], corps)
    lignes = journal.lister(chemin, 10)
    assert len(lignes) == 1 and lignes[0]["commit_hash"] == "def5678"


def test_un_emetteur_ne_peut_pas_ecraser_un_autre(client_central):
    client, jetons, chemin = client_central
    corps = lot(evenement(message="original"))
    post(client, jetons["sara"], corps)
    corps["evenements"][0]["message"] = "falsifié"
    reponse = post(client, jetons["youssef"], corps).get_json()
    assert reponse["acceptes"] == [] and "autre émetteur" in reponse["rejetes"][0]["raison"]
    assert journal.lister(chemin, 1)[0]["message"] == "original"


@pytest.mark.parametrize("modification", [
    {"verdict": "PIRATE"}, {"source": "inconnue"}, {"uid": "pas-un-uid"}, {"date": "hier"},
    {"date": (datetime.now() + timedelta(days=30)).isoformat()}, {"date": "1999-01-01T00:00:00"},
    {"projet": ""}, {"projet": 42}, {"code": "dix"}, {"etapes": [{"statut": "inconnu"}]},
    {"etapes": "texte"}, {"fichiers": [1, 2]}, {"options": [1]},
])
def test_ingest_rejette_les_evenements_invalides(client_central, modification):
    client, jetons, chemin = client_central
    reponse = post(client, jetons["sara"], lot(evenement(**modification))).get_json()
    assert reponse["acceptes"] == [] and len(reponse["rejetes"]) == 1
    assert journal.lister(chemin, 10) == []


def test_ingest_reconstruit_les_etapes(client_central):
    """Un événement malformé ne doit jamais pouvoir casser l'affichage du tableau de bord."""
    client, jetons, chemin = client_central
    etapes = [{"nom": "Bandit", "statut": "echec", "pirate": "<script>", "constats": [{"regle": "B1"}]}]
    post(client, jetons["sara"], lot(evenement("BLOQUEE", etapes=etapes)))
    assert client.get("/").status_code == 200 and client.get("/evenement/1").status_code == 200
    stocke = json.loads(journal.lister(chemin, 1)[0]["etapes"])
    assert "pirate" not in stocke[0] and stocke[0]["constats"][0]["fichier"] == ""


def test_ingest_formats_invalides(client_central):
    client, jetons, _ = client_central
    assert post(client, jetons["sara"], [1, 2]).status_code == 400
    assert post(client, jetons["sara"], {"evenements": "x"}).status_code == 400
    assert post(client, jetons["sara"], {"evenements": [evenement()] * (central.LOT_MAX + 1)}).status_code == 400


def test_ingest_corps_trop_gros(client_central):
    client, jetons, _ = client_central
    gros = {"evenements": [], "bourrage": "x" * (tableau.CORPS_MAX + 10)}
    assert post(client, jetons["sara"], gros).status_code == 413


def test_ping(client_central):
    client, jetons, _ = client_central
    assert client.get("/api/ping", headers={"Authorization": "Bearer " + jetons["sara"]}).get_json()["nom"] == "Sara K."
    assert client.get("/api/ping").status_code == 401


# --- mot de passe du tableau de bord -------------------------------------------

def test_mot_de_passe_protege_le_tableau_de_bord(tmp_path):
    chemin = tmp_path / "c.db"
    client = tableau.create_app(chemin, mot_de_passe="solide-123").test_client()
    assert client.get("/").status_code == 401 and "WWW-Authenticate" in client.get("/").headers
    assert client.get("/export.csv").status_code == 401 and client.get("/api/stats").status_code == 401
    import base64
    def entete(mdp, utilisateur="chef"):
        return {"Authorization": "Basic " + base64.b64encode(("%s:%s" % (utilisateur, mdp)).encode()).decode()}
    assert client.get("/", headers=entete("solide-123")).status_code == 200
    assert client.get("/", headers=entete("faux")).status_code == 401
    assert client.get("/", headers=entete("solide-123", "admin")).status_code == 401


def test_ingest_reste_accessible_avec_mot_de_passe(tmp_path):
    chemin = tmp_path / "c.db"
    jeton = central.creer_jeton(chemin, "Sara")
    client = tableau.create_app(chemin, mot_de_passe="solide-123").test_client()
    assert post(client, jeton, lot(evenement())).status_code == 200


def test_serveur_refuse_de_demarrer_sans_mot_de_passe(monkeypatch, capsys):
    monkeypatch.delenv("SECUREGATE_MOT_DE_PASSE", raising=False)
    assert lanceur.main(["--serveur"]) == 2
    monkeypatch.setenv("SECUREGATE_MOT_DE_PASSE", "court")
    assert lanceur.main(["--serveur"]) == 2
    assert "mot de passe" in capsys.readouterr().out


def test_commande_jeton(tmp_path, capsys):
    base = str(tmp_path / "c.db")
    assert lanceur.main(["--db", base, "jeton", "creer", "Sara K."]) == 0
    assert "sg_" in capsys.readouterr().out
    assert lanceur.main(["--db", base, "jeton", "creer", "  "]) == 64
    assert lanceur.main(["--db", base, "jeton", "lister"]) == 0 and "Sara K." in capsys.readouterr().out
    assert lanceur.main(["--db", base, "jeton", "revoquer", "1"]) == 0
    assert lanceur.main(["--db", base, "jeton", "revoquer", "9"]) == 1


# --- machines -----------------------------------------------------------------

def test_machines_actives_silencieuses_et_jamais_connectees(tmp_path):
    chemin = tmp_path / "c.db"
    for nom in ("Sara", "Youssef", "Nadia", "Amine"):
        central.creer_jeton(chemin, nom)
    central.revoquer_jeton(chemin, 4)
    maintenant = datetime.now()
    central.traiter_lot(chemin, "Sara", [dict(evenement(), uid="a" * 32)])
    central.traiter_lot(chemin, "Youssef", [dict(evenement(date=(maintenant - timedelta(days=9)).isoformat(timespec="seconds")), uid="b" * 32)])
    etats = {m["nom"]: m["statut"] for m in central.machines(chemin)}
    assert etats["Sara"] == "Active"
    assert etats["Youssef"].startswith("Silencieuse depuis 9")
    assert etats["Nadia"] == "Jamais connectée"
    assert etats["Amine"] == "Jeton révoqué"


def test_machines_ordre_les_problemes_d_abord(tmp_path):
    chemin = tmp_path / "c.db"
    central.creer_jeton(chemin, "Sara")
    central.creer_jeton(chemin, "Nadia")
    central.traiter_lot(chemin, "Sara", [dict(evenement(), uid="a" * 32)])
    assert [m["nom"] for m in central.machines(chemin)] == ["Nadia", "Sara"]


def test_page_machines(tmp_path):
    chemin = tmp_path / "c.db"
    central.creer_jeton(chemin, "Sara <b>")
    texte = tableau.create_app(chemin).test_client().get("/machines").get_data(as_text=True)
    assert "Jamais connectée" in texte and "<b>" not in texte


# --- poste de travail : configuration et envoi -------------------------------

def test_config_ecriture_lecture_et_droits(tmp_path):
    chemin = synchro.ecrire_config("http://serveur:8080/", "sg_abc")
    assert stat.S_IMODE(os.stat(chemin).st_mode) == 0o600
    assert synchro.lire_config() == {"url": "http://serveur:8080", "token": "sg_abc"}


def test_config_absente_ou_invalide(tmp_path, monkeypatch):
    assert synchro.lire_config() is None
    with pytest.raises(ValueError):
        synchro.ecrire_config("ftp://x", "sg_abc")
    (tmp_path / "aucune-config.json").write_text("pas du json")
    assert synchro.lire_config() is None


def test_config_par_variables_d_environnement(monkeypatch):
    monkeypatch.setenv("SECUREGATE_URL", "https://srv")
    monkeypatch.setenv("SECUREGATE_TOKEN", "sg_x")
    assert synchro.lire_config() == {"url": "https://srv", "token": "sg_x"}


def test_envoi_reussi_marque_les_evenements(tmp_path, serveur):
    base = tmp_path / "poste.db"
    journal.enregistrer(base, evenement())
    journal.enregistrer(base, evenement("BLOQUEE", projet="portail"))
    bilan = synchro.envoyer(base, config(serveur))
    assert (bilan["etat"], bilan["envoyes"], bilan["restants"]) == ("ok", 2, 0)
    assert len(journal.lister(serveur["chemin"], 10)) == 2
    assert synchro.envoyer(base, config(serveur))["envoyes"] == 0


def test_envoi_hors_ligne_garde_les_evenements(tmp_path):
    base = tmp_path / "poste.db"
    journal.enregistrer(base, evenement())
    bilan = synchro.envoyer(base, {"url": "http://127.0.0.1:9", "token": "sg_x"}, delai=1)
    assert bilan["etat"] == "injoignable" and bilan["restants"] == 1


def test_renvoi_apres_retour_du_serveur(tmp_path, serveur):
    base = tmp_path / "poste.db"
    journal.enregistrer(base, evenement())
    assert synchro.envoyer(base, {"url": "http://127.0.0.1:9", "token": "sg_x"}, delai=1)["restants"] == 1
    assert synchro.envoyer(base, config(serveur))["envoyes"] == 1


def test_envoi_jeton_revoque(tmp_path, serveur):
    central.revoquer_jeton(serveur["chemin"], 1)
    base = tmp_path / "poste.db"
    journal.enregistrer(base, evenement())
    bilan = synchro.envoyer(base, config(serveur))
    assert bilan["etat"] == "refuse" and bilan["restants"] == 1


def test_evenement_rejete_n_est_pas_renvoye_indefiniment(tmp_path, serveur):
    base = tmp_path / "poste.db"
    journal.enregistrer(base, evenement(projet="x" * 1))
    with journal.connexion(base) as c:
        c.execute("UPDATE evenements SET verdict = 'BIZARRE'")
    bilan = synchro.envoyer(base, config(serveur))
    assert bilan["envoyes"] == 0 and bilan["restants"] == 0
    with journal.connexion(base) as c:
        assert c.execute("SELECT envoye FROM evenements").fetchone()[0] == 2


def test_non_configure_ne_fait_rien(tmp_path):
    base = tmp_path / "poste.db"
    journal.enregistrer(base, evenement())
    bilan = synchro.envoyer(base)
    assert bilan["etat"] == "non_configure" and bilan["restants"] == 1


def test_les_evenements_de_demo_restent_locaux(tmp_path):
    base = tmp_path / "poste.db"
    journal.enregistrer(base, evenement(source="demo"))
    assert synchro.nombre_en_attente(base) == 0


def test_lier_commit_remet_l_evenement_a_envoyer(tmp_path):
    base = tmp_path / "poste.db"
    numero = journal.enregistrer(base, evenement(source="pre-commit", commit_hash=None, message=None, branche=None))
    with journal.connexion(base) as c:
        c.execute("UPDATE evenements SET envoye = 1")
        c.execute("UPDATE evenements SET commit_hash = 'a1', message = 'm', envoye = 0 WHERE id = ?", (numero,))
    assert synchro.nombre_en_attente(base) == 1


def test_migration_d_un_ancien_journal(tmp_path):
    ancien = tmp_path / "ancien.db"
    with sqlite3.connect(str(ancien)) as c:
        c.execute("CREATE TABLE evenements (id INTEGER PRIMARY KEY AUTOINCREMENT, date TEXT NOT NULL, source TEXT NOT NULL,"
                  " projet TEXT NOT NULL, branche TEXT, auteur TEXT, commit_hash TEXT, message TEXT,"
                  " fichiers TEXT NOT NULL DEFAULT '[]', verdict TEXT NOT NULL, code INTEGER, etape_bloquante TEXT,"
                  " duree_s REAL, options TEXT NOT NULL DEFAULT '{}', etapes TEXT NOT NULL DEFAULT '[]', trace TEXT, detail TEXT)")
        c.execute("INSERT INTO evenements (date, source, projet, verdict) VALUES ('2026-01-01T10:00:00', 'manuel', 'p', 'AUTORISEE')")
        c.execute("INSERT INTO evenements (date, source, projet, verdict) VALUES ('2026-01-02T10:00:00', 'manuel', 'p', 'AUTORISEE')")
    assert synchro.nombre_en_attente(ancien) == 0  # l'historique d'avant n'est pas envoyé
    with journal.connexion(ancien) as c:
        uids = [l[0] for l in c.execute("SELECT uid FROM evenements")]
    assert len(set(uids)) == 2 and all(uids)


def test_connecter_ecrit_la_config_seulement_si_le_serveur_repond(tmp_path, serveur, capsys):
    assert synchro.main(["connecter", "--url", serveur["url"], "--token", "sg_faux"]) == 1
    assert synchro.lire_config() is None
    assert synchro.main(["connecter", "--url", serveur["url"], "--token", serveur["jetons"]["Sara K."]]) == 0
    assert synchro.lire_config()["url"] == serveur["url"] and "Sara K." in capsys.readouterr().out
    assert synchro.main(["connecter", "--url", "pas-une-adresse", "--token", "x"]) == 64
    assert synchro.main(["connecter", "--url", "http://127.0.0.1:9", "--token", "sg_x"]) == 1


def test_une_panne_du_central_ne_change_pas_le_verdict(tmp_path, monkeypatch):
    from pipeline import devsecops
    monkeypatch.setattr(devsecops, "DOSSIER_RAPPORTS", tmp_path)
    monkeypatch.setattr(devsecops, "lancer_chaine", lambda *a, **k: (10, []))
    monkeypatch.setattr(devsecops, "creer_dossier", lambda d: tmp_path)
    monkeypatch.setattr(devsecops, "chemin_relatif", lambda d: "trace")
    for nom in ("ecrire_rapport", "ecrire_junit", "ajouter_historique"):
        monkeypatch.setattr(devsecops, nom, lambda *a, **k: None)
    monkeypatch.setattr(devsecops.journal, "construire_evenement", lambda *a, **k: evenement("BLOQUEE", source="pre-push"))
    monkeypatch.setattr(devsecops.synchro, "envoyer", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("panne")))
    assert devsecops.main([]) == 10


def test_un_evenement_complete_ne_laisse_pas_de_trou_dans_les_numeros(tmp_path):
    """Le commit est relié après coup : le même événement est renvoyé, sans consommer de numéro."""
    chemin = tmp_path / "c.db"
    premier, second = evenement(uid="a" * 32, commit_hash=None), evenement(uid="b" * 32)
    central.traiter_lot(chemin, "Sara", [premier])
    for _ in range(3):
        assert central.traiter_lot(chemin, "Sara", [dict(premier, commit_hash="abc1234")])["acceptes"] == ["a" * 32]
    central.traiter_lot(chemin, "Sara", [second])
    with journal.connexion(chemin) as base:
        lignes = [tuple(l) for l in base.execute("SELECT id, commit_hash FROM evenements ORDER BY id")]
    assert lignes == [(1, "abc1234"), (2, "abc1234")]
    assert central.traiter_lot(chemin, "Omar", [dict(premier, commit_hash="fffffff")])["acceptes"] == []  # pas son événement
