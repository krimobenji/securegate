"""Tests de l'orchestrateur pipeline/devsecops.py (sans lancer les vrais outils)."""
import json
import subprocess
import xml.etree.ElementTree as ET

import pytest

from pipeline import devsecops


# ---------- outils de test : une fausse chaîne de 5 étapes ----------
def fausses_etapes():
    codes = ((1, 10), (2, 15), (3, 20), (4, 30), (5, 40))
    return [{"num": n, "nom": "Etape %d" % n, "code": c} for n, c in codes]


@pytest.fixture
def chaine(monkeypatch):
    """Remplace les vraies étapes par des fausses. Retourne la liste des étapes exécutées."""
    etat = {"echecs": set(), "executees": []}

    def faux_executer(etape):
        etat["executees"].append(etape["num"])
        if etape["num"] in etat["echecs"]:
            return {"statut": "echec", "constats": [], "detail": "boom"}
        return {"statut": "ok", "constats": [], "detail": ""}

    monkeypatch.setattr(devsecops, "etapes", fausses_etapes)
    monkeypatch.setattr(devsecops, "executer", faux_executer)
    return etat


TOUTES = [1, 2, 3, 4, 5]


# ---------- options : --stages ----------
def test_selection_par_defaut():
    assert devsecops.lire_selection(None) == TOUTES


def test_selection_liste_et_plage():
    assert devsecops.lire_selection("1,3") == [1, 3]
    assert devsecops.lire_selection("3-5") == [3, 4, 5]


@pytest.mark.parametrize("texte", ["abc", "0", "6", "1,9", "3-9"])
def test_selection_invalide(texte):
    with pytest.raises(ValueError):
        devsecops.lire_selection(texte)


def test_mauvaise_utilisation_donne_code_64(capsys):
    with pytest.raises(SystemExit) as sortie:
        devsecops.lire_arguments(["--option-inconnue"])
    assert sortie.value.code == 64


# ---------- options : --strict et environnement ----------
def test_strict_remplace_ll_par_l():
    liste = devsecops.etapes()
    devsecops.appliquer_strict(liste)
    bandit = [e for e in liste if e["num"] == 4][0]["cmd"]
    assert "-l" in bandit and "-ll" not in bandit


def test_outil_manquant_detecte():
    liste = [{"num": 5, "nom": "Semgrep", "cmd": None}]
    assert devsecops.verifier_environnement(liste, [5])
    assert devsecops.verifier_environnement(liste, [1, 2]) == []


# ---------- lecture des sorties des outils ----------
def test_analyse_bandit_json():
    sortie = json.dumps({"results": [{
        "filename": str(devsecops.RACINE / "app" / "repository.py"), "line_number": 46,
        "test_id": "B608", "issue_text": "Possible SQL injection",
        "issue_severity": "MEDIUM", "more_info": "https://exemple"}]})
    constat = devsecops.analyser_bandit(sortie)[0]
    assert constat["fichier"] == "app/repository.py"
    assert constat["ligne"] == 46 and constat["regle"] == "B608"
    assert constat["gravite"] == "Medium"
    assert "paramétrée" in constat["correctif"]


def test_analyse_bandit_sortie_illisible():
    assert devsecops.analyser_bandit("pas du json") == []


def test_analyse_secrets_avec_et_sans_conseil():
    sortie = ("app/config.py:5  règle : mot-de-passe  |  conseil : utiliser une variable\n"
              "app/autre.py:9  règle : cle-api\n")
    constats = devsecops.analyser_secrets(sortie)
    assert [c["ligne"] for c in constats] == [5, 9]
    assert constats[0]["correctif"] == "utiliser une variable"
    assert "variable d'environnement" in constats[1]["correctif"]


def test_analyse_pytest_echec_de_test():
    constats = devsecops.analyser_pytest("FAILED tests/test_api.py::test_x - AssertionError: assert 1 == 2")
    assert constats[0]["regle"] == "test_x"
    assert constats[0]["fichier"] == "tests/test_api.py"


# ---------- comportement de la chaîne ----------
def test_chaine_saine(chaine):
    code, bilan = devsecops.lancer_chaine(TOUTES)
    assert code == 0 and bilan["verdict"] == "AUTORISEE"
    assert chaine["executees"] == TOUTES


def test_arret_au_premier_echec(chaine):
    chaine["echecs"] = {3, 4}
    code, bilan = devsecops.lancer_chaine(TOUTES)
    assert code == 20
    assert chaine["executees"] == [1, 2, 3]
    assert bilan["echecs"] == ["3/5 Etape 3"]
    assert bilan["etapes"][3]["statut"] == "non_execute"


def test_keep_going_continue_et_garde_le_premier_code(chaine):
    chaine["echecs"] = {3, 4}
    code, bilan = devsecops.lancer_chaine(TOUTES, keep_going=True)
    assert code == 20
    assert chaine["executees"] == TOUTES
    assert len(bilan["echecs"]) == 2


def test_controle_partiel_n_autorise_pas_la_livraison(chaine, capsys):
    code, bilan = devsecops.lancer_chaine([1, 3])
    sortie = capsys.readouterr().out
    assert code == 0 and bilan["verdict"] == "PARTIEL"
    assert "LIVRAISON AUTORISÉE" not in sortie
    assert chaine["executees"] == [1, 3]


def test_environnement_incomplet_donne_code_2(chaine, monkeypatch):
    monkeypatch.setattr(devsecops, "verifier_environnement", lambda liste, selection: ["semgrep"])
    code, bilan = devsecops.lancer_chaine(TOUTES)
    assert code == 2 and bilan["verdict"] == "ENVIRONNEMENT"
    assert chaine["executees"] == []


# ---------- traces ----------
def test_main_ecrit_les_traces(chaine, monkeypatch, tmp_path):
    monkeypatch.setattr(devsecops, "DOSSIER_RAPPORTS", tmp_path / "rapports")
    chaine["echecs"] = {4}
    assert devsecops.main([]) == 30
    dossiers = [d for d in (tmp_path / "rapports").iterdir() if d.is_dir()]
    assert len(dossiers) == 1
    rapport = json.loads((dossiers[0] / "report.json").read_text(encoding="utf-8"))
    assert rapport["verdict"] == "BLOQUEE" and rapport["exit_code"] == 30
    suite = ET.parse(dossiers[0] / "junit.xml").getroot()
    assert suite.get("failures") == "1" and suite.get("skipped") == "1"
    assert "LIVRAISON BLOQUÉE" in (dossiers[0] / "console.log").read_text(encoding="utf-8")
    historique = (tmp_path / "rapports" / "historique.log").read_text(encoding="utf-8")
    assert "code 30" in historique


def test_mauvaise_commande_ne_cree_aucune_trace(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(devsecops, "DOSSIER_RAPPORTS", tmp_path / "rapports")
    with pytest.raises(SystemExit):
        devsecops.main(["--stages", "9"])
    assert not (tmp_path / "rapports").exists()


# ---------- le vrai démarrage de l'application ----------
def test_smoke_test_reel():
    reussite, texte = devsecops.smoke_test()
    assert reussite, texte


# ---------------------------------------------------------------- SecureGate se contrôle en entier

def test_tout_dossier_de_code_du_depot_est_controle_ou_exclu_volontairement():
    """Un nouveau dossier Python doit entrer dans SOURCES_SECUREGATE : sinon il échapperait aux contrôles sans qu'on le voie."""
    exclus = {"tests", "examples"}  # tests : faux secrets nécessaires aux essais ; examples : défauts volontaires
    suivis = subprocess.run(["git", "ls-files", "*.py"], cwd=devsecops.RACINE, capture_output=True, text=True).stdout.split()
    if not suivis:
        pytest.skip("pas de dépôt Git ici (image Docker)")
    dossiers = {f.split("/")[0] for f in suivis}
    assert dossiers - exclus == set(devsecops.SOURCES_SECUREGATE)


def test_les_controles_de_securite_portent_sur_tout_le_code_de_securegate():
    par_numero = {e["num"]: e for e in devsecops.etapes()}
    for numero in (3, 4, 5):
        assert set(devsecops.SOURCES_SECUREGATE) <= set(par_numero[numero]["cmd"])
    assert ["--cov=" + s for s in devsecops.SOURCES_SECUREGATE] == [m for m in par_numero[1]["cmd"] if m.startswith("--cov=")]


def test_les_commandes_make_portent_sur_les_memes_dossiers():
    makefile = (devsecops.RACINE / "Makefile").read_text(encoding="utf-8")
    ligne = next(l for l in makefile.splitlines() if l.startswith("SOURCES :="))
    assert ligne.split(":=")[1].split() == list(devsecops.SOURCES_SECUREGATE)


def test_aucun_secret_dans_tout_le_code_de_securegate():
    r = subprocess.run([devsecops.PY, "security/secret_scan.py", *devsecops.SOURCES_SECUREGATE],
                       cwd=devsecops.RACINE, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
