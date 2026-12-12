"""Tests de la phase C : couverture OWASP Top 10 (catalogue, règles Semgrep, dépendances, gravités, tableau de bord)."""
import json
import os
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

import pytest

from dashboard import app as tableau
from dashboard import central
from pipeline import devsecops, journal, projet
from security import dependances, owasp

RACINE = Path(__file__).resolve().parent.parent
REGLES = RACINE / "security" / "semgrep" / "owasp"
CAS = Path(__file__).resolve().parent / "owasp_cas"


@pytest.fixture(autouse=True)
def sans_variables_git(monkeypatch):
    for nom in list(os.environ):
        if nom.startswith("GIT_"):
            monkeypatch.delenv(nom)


def semgrep():
    return devsecops.outil("semgrep")


# --- catalogue -------------------------------------------------------------------------

def test_catalogue_contient_les_dix_categories():
    assert list(owasp.CATEGORIES) == ["A%02d" % n for n in range(1, 11)]
    for code, fiche in owasp.CATEGORIES.items():
        assert owasp.code_valide(code)
        assert fiche["couverture"] in owasp.LIBELLES_COUVERTURE
        assert fiche["nom"] and fiche["detecte"] and fiche["limite"], code
    assert owasp.libelle("A05") == "A05:2025 Injection"
    assert owasp.libelle("A99") == "" and owasp.libelle("") == ""


def test_code_valide_refuse_les_valeurs_etranges():
    for mauvais in ("A00", "A11", "a05", "A5", "A05 ", None, 5, "A05:2025"):
        assert not owasp.code_valide(mauvais)


def test_classement_des_regles_historiques_bandit_et_metadonnees():
    assert owasp.categorie_de("B608") == "A05" and owasp.categorie_de("B324") == "A04"
    assert owasp.categorie_de("securegate-sql-fstring") == "A05"
    assert owasp.categorie_de("mot-de-passe-en-clair") == "A07"
    assert owasp.categorie_de("inconnue") == ""
    assert owasp.categorie_de("x", {"owasp": "A09"}) == "A09"
    assert owasp.categorie_de("B608", {"owasp": "n'importe quoi"}) == "A05"
    assert set(owasp.CATEGORIE_DES_REGLES.values()) <= set(owasp.CATEGORIES)


# --- règles Semgrep : un cas « doit être signalé » et un cas « ne doit pas l'être » par règle ------

def lire_marqueurs():
    attendu, interdit = set(), set()
    for fichier in sorted(CAS.glob("*.py")):
        for numero, ligne in enumerate(fichier.read_text(encoding="utf-8").splitlines(), start=1):
            m = re.match(r"\s*# (ruleid|ok): (\S+)", ligne)
            if m:
                (attendu if m.group(1) == "ruleid" else interdit).add((fichier.name, numero + 1, m.group(2)))
    return attendu, interdit


def regles_declarees():
    ids = {}
    for fichier in sorted(REGLES.glob("*.yml")):
        texte = fichier.read_text(encoding="utf-8")
        for bloc in re.split(r"\n  - id: ", "\n" + texte)[1:]:
            identifiant = bloc.split("\n", 1)[0].strip()
            m = re.search(r"metadata: \{owasp: (A\d\d)\}", bloc)
            ids[identifiant] = (m.group(1) if m else None, fichier.name)
    return ids


def test_chaque_regle_a_sa_categorie_son_fichier_et_ses_cas_de_test():
    declarees = regles_declarees()
    assert len(declarees) >= 30
    attendu, interdit = lire_marqueurs()
    for identifiant, (code, fichier) in declarees.items():
        assert identifiant.startswith("securegate-owasp-a")
        assert code and owasp.code_valide(code), identifiant
        assert fichier.startswith(code.lower() + "_"), "%s est rangée dans %s" % (identifiant, fichier)
        assert any(t[2] == identifiant for t in attendu), "aucun cas « ruleid » pour " + identifiant
        assert any(t[2] == identifiant for t in interdit), "aucun cas « ok » pour " + identifiant
    assert {c for c, _ in declarees.values()} == set(owasp.CATEGORIES) - {"A03", "A06"}


@pytest.mark.skipif(semgrep() is None, reason="semgrep n'est pas installé")
def test_les_regles_signalent_exactement_les_cas_attendus():
    r = subprocess.run([semgrep(), "--config", str(REGLES), "--metrics=off", "--disable-version-check", "--quiet",
                        "--json", *map(str, sorted(CAS.glob("*.py")))],  # fichiers nommés : Semgrep ignore sinon tout dossier « tests »
                       capture_output=True, text=True, timeout=300)
    donnees = json.loads(r.stdout)
    assert donnees["errors"] == [], donnees["errors"]
    trouve = {(Path(x["path"]).name, x["start"]["line"], x["check_id"].split(".")[-1]) for x in donnees["results"]}
    attendu, interdit = lire_marqueurs()
    assert attendu - trouve == set(), "alertes manquantes"
    assert trouve - attendu == set(), "fausses alertes"
    assert not trouve & interdit


# --- dépendances (A03) et modèle de menaces (A06) -------------------------------------------

def test_dependances_signale_versions_libres_et_sources_non_sures(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "# commentaire\nflask==3.1.3\nrequests>=2\nnumpy\n-r autre.txt\n"
        "--index-url http://pypi.interne/simple\n--extra-index-url https://pypi.interne/simple\n"
        "paquet @ https://exemple.org/p.whl\nclick[extra]==8.0 ; python_version > '3'\n", encoding="utf-8")
    par_regle = {}
    for c in dependances.controler_dependances(tmp_path):
        par_regle.setdefault(c["regle"], []).append(c["ligne"])
    assert par_regle["securegate-owasp-a03-dependance-non-epinglee"] == [3, 4]
    assert par_regle["securegate-owasp-a03-source-non-chiffree"] == [6]
    assert par_regle["securegate-owasp-a03-source-supplementaire"] == [7]


def test_dependances_lit_la_racine_et_requirements_mais_pas_les_sous_dossiers_quelconques(tmp_path):
    assert dependances.controler_dependances(tmp_path) == []
    for dossier in (".venv/lib", "examples/demo", "tests"):
        (tmp_path / dossier).mkdir(parents=True)
        (tmp_path / dossier / "requirements.txt").write_text("numpy\n")
    assert dependances.controler_dependances(tmp_path) == []
    (tmp_path / "requirements").mkdir()
    (tmp_path / "requirements" / "prod.txt").write_text("numpy\n")
    assert [c["fichier"] for c in dependances.controler_dependances(tmp_path)] == ["requirements/prod.txt"]


def test_dependances_gravites_et_categories(tmp_path):
    (tmp_path / "requirements-dev.txt").write_text("numpy\nhttp://exemple.org/p.whl\n")
    constats = dependances.controler_dependances(tmp_path)
    assert {(c["gravite"], c["owasp"]) for c in constats} == {("Moyenne", "A03"), ("Haute", "A03")}
    assert all(c["fichier"] == "requirements-dev.txt" for c in constats)


def test_modele_de_menaces_exige_en_avertissement(tmp_path):
    constats = dependances.controler_conception(tmp_path)
    assert [c["regle"] for c in constats] == ["securegate-owasp-a06-modele-de-menaces-absent"]
    assert constats[0]["owasp"] == "A06" and constats[0]["gravite"] == "Moyenne"
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "modele_menaces.md").write_text("# menaces\n")
    assert dependances.controler_conception(tmp_path) == []


def test_securegate_possede_son_propre_modele_de_menaces_et_des_dependances_epinglees():
    assert dependances.controler(RACINE) == []


# --- configuration : niveau et règles ignorées -------------------------------------------------

def test_configuration_owasp_par_defaut_et_valide(tmp_path):
    assert projet.proposer(tmp_path)["owasp"] == {"niveau": "haute", "ignorer": []}
    (tmp_path / "m.py").write_text("x = 1\n")
    config = projet.valider(tmp_path, {"owasp": {"niveau": "moyenne", "ignorer": ["b-regle", "a-regle", "a-regle"]}})
    assert config["owasp"] == {"niveau": "moyenne", "ignorer": ["a-regle", "b-regle"]}
    assert projet.valider(tmp_path, {})["owasp"] == {"niveau": "haute", "ignorer": []}


@pytest.mark.parametrize("brut", [
    {"niveau": "basse"}, {"niveau": 3}, {"ignorer": "x"}, {"ignorer": ["a b"]}, {"ignorer": [1]},
    {"ignorer": ["a"] * 51}, {"inconnu": 1}, "haute", ["haute"]])
def test_configuration_owasp_invalide(tmp_path, brut):
    (tmp_path / "m.py").write_text("x = 1\n")
    with pytest.raises(projet.ConfigInvalide):
        projet.valider(tmp_path, {"owasp": brut})


# --- gravités : ce qui bloque et ce qui avertit -------------------------------------------------

def alerte(regle, gravite):
    return devsecops.constat("a.py", 1, regle, "d", "c", gravite)


@pytest.fixture
def isole(tmp_path, monkeypatch):
    for nom in ("CIBLE", "CONFIG", "DOSSIER_RAPPORTS"):
        monkeypatch.setattr(devsecops, nom, getattr(devsecops, nom))
    monkeypatch.setattr(devsecops, "DOSSIER_RAPPORTS", tmp_path / "rapports")
    monkeypatch.chdir(tmp_path)


def test_separation_par_gravite_selon_le_niveau(monkeypatch):
    constats = [alerte("r1", "Haute"), alerte("r2", "Moyenne"), alerte("r3", "Faible"), alerte("r4", "Moyenne")]
    monkeypatch.setattr(devsecops, "CONFIG", {"owasp": {"niveau": "haute", "ignorer": ["r4"]}})
    bloquants, avert = devsecops.separer_par_gravite(constats)
    assert [c["regle"] for c in bloquants] == ["r1"] and [c["regle"] for c in avert] == ["r2", "r3"]
    monkeypatch.setattr(devsecops, "CONFIG", {"owasp": {"niveau": "moyenne", "ignorer": []}})
    bloquants, avert = devsecops.separer_par_gravite(constats)
    assert [c["regle"] for c in bloquants] == ["r1", "r2", "r4"] and [c["regle"] for c in avert] == ["r3"]
    monkeypatch.setattr(devsecops, "CONFIG", None)
    assert [c["regle"] for c in devsecops.separer_par_gravite(constats)[0]] == ["r1"]


def test_regles_semgrep_invalides_bloquent_au_lieu_de_passer_en_silence():
    faux = subprocess.CompletedProcess([], 7, stdout='{"results": [], "errors": []}', stderr="Invalid YAML file security/semgrep/x.yml")
    resultat = devsecops.resultat_owasp(faux)
    assert resultat["statut"] == "echec"
    assert resultat["constats"][0]["regle"] == "semgrep-erreur" and resultat["constats"][0]["gravite"] == "Haute"


def test_constat_recoit_sa_categorie_automatiquement():
    assert devsecops.constat("a.py", 1, "B608", "d", "c")["owasp"] == "A05"
    assert devsecops.constat("a.py", 1, "inconnue", "d", "c")["owasp"] == ""
    assert devsecops.constat("a.py", 1, "inconnue", "d", "c", owasp="A09")["owasp"] == "A09"


# --- la chaîne complète sur un projet client ------------------------------------------------------

def creer_client(tmp_path, code, config=None):
    client = tmp_path / "client"
    (client / "src").mkdir(parents=True)
    (client / "src" / "m.py").write_text(code, encoding="utf-8")
    (client / "docs").mkdir()
    (client / "docs" / "modele_menaces.md").write_text("# menaces\n")
    base = {"version": 1, "nom": "client-owasp", "sources": ["src"], "tests": None, "demarrage": None}
    base.update(config or {})
    (client / "securegate.json").write_text(json.dumps(base), encoding="utf-8")
    return client


pytestmark_semgrep = pytest.mark.skipif(semgrep() is None, reason="semgrep n'est pas installé")


@pytestmark_semgrep
def test_alerte_haute_bloque_et_nomme_la_categorie(isole, tmp_path, capsys):
    client = creer_client(tmp_path, "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n")
    assert devsecops.main(["--cible", str(client), "--stages", "5"]) == 40
    sortie = capsys.readouterr().out
    assert "securegate-owasp-a02-debug-actif" in sortie
    assert "OWASP     : A02:2025 Mauvaise configuration de sécurité" in sortie
    assert "LIVRAISON BLOQUÉE" in sortie


@pytestmark_semgrep
def test_alerte_moyenne_avertit_sans_bloquer_puis_bloque_au_niveau_moyenne(isole, tmp_path, capsys):
    code = "def f(g):\n    try:\n        g()\n    except ValueError:\n        pass\n"
    client = creer_client(tmp_path, code)
    assert devsecops.main(["--cible", str(client)]) == 0
    sortie = capsys.readouterr().out
    assert "Avertissement : src/m.py (ligne 2), règle securegate-owasp-a10-erreur-avalee" in sortie
    assert "A10:2025 Mauvaise gestion des conditions exceptionnelles" in sortie
    assert "LIVRAISON AUTORISÉE" in sortie and "1 avertissement(s) OWASP" in sortie
    client = creer_client(tmp_path / "strict", code, {"owasp": {"niveau": "moyenne", "ignorer": []}})
    assert devsecops.main(["--cible", str(client), "--stages", "5"]) == 40
    assert "LIVRAISON BLOQUÉE" in capsys.readouterr().out


@pytestmark_semgrep
def test_regle_ignoree_dans_la_configuration_disparait(isole, tmp_path, capsys):
    code = "def f(g):\n    try:\n        g()\n    except ValueError:\n        pass\n"
    client = creer_client(tmp_path, code, {"owasp": {"niveau": "moyenne",
                                                    "ignorer": ["securegate-owasp-a10-erreur-avalee"]}})
    assert devsecops.main(["--cible", str(client), "--stages", "5"]) == 0
    assert "Avertissement" not in capsys.readouterr().out


@pytestmark_semgrep
def test_commentaire_nosemgrep_ecarte_une_alerte_assumee(isole, tmp_path, capsys):
    code = ("def f(g):\n    # nosemgrep: securegate-owasp-a10-erreur-avalee\n    try:\n        g()\n"
            "    except ValueError:\n        pass\n")
    client = creer_client(tmp_path, code)
    assert devsecops.main(["--cible", str(client), "--stages", "5"]) == 0
    assert "Avertissement" not in capsys.readouterr().out


@pytestmark_semgrep
def test_dependance_non_epinglee_et_modele_absent_sont_des_avertissements(isole, tmp_path, capsys):
    client = creer_client(tmp_path, "x = 1\n")
    (client / "requirements.txt").write_text("flask\n")
    (client / "docs" / "modele_menaces.md").unlink()
    assert devsecops.main(["--cible", str(client), "--stages", "5"]) == 0
    sortie = capsys.readouterr().out
    assert "securegate-owasp-a03-dependance-non-epinglee" in sortie and "A06:2025" in sortie


@pytestmark_semgrep
def test_source_de_paquets_http_bloque(isole, tmp_path, capsys):
    client = creer_client(tmp_path, "x = 1\n")
    (client / "requirements.txt").write_text("--index-url http://pypi.interne/simple\nflask==3.1.3\n")
    assert devsecops.main(["--cible", str(client), "--stages", "5"]) == 40
    assert "A03:2025" in capsys.readouterr().out


@pytestmark_semgrep
def test_avertissements_enregistres_dans_le_journal_et_la_categorie_des_blocages(isole, tmp_path):
    code = "def f(g):\n    try:\n        g()\n    except ValueError:\n        pass\n"
    client = creer_client(tmp_path, code)
    devsecops.main(["--cible", str(client)])
    base = tmp_path / "rapports" / "securegate.db"
    with journal.connexion(base) as connexion:
        etapes = json.loads(connexion.execute("SELECT etapes FROM evenements").fetchone()["etapes"])
    avert = etapes[4]["avertissements"]
    assert avert[0]["regle"] == "securegate-owasp-a10-erreur-avalee" and avert[0]["owasp"] == "A10"


# --- serveur central et tableau de bord -------------------------------------------------------------

def test_serveur_central_ne_garde_qu_une_categorie_valide_et_les_avertissements():
    brut = {"fichier": "a.py", "ligne": 1, "regle": "r", "description": "d", "correctif": "c", "gravite": "Haute",
            "owasp": "A05"}
    assert central.nettoyer_constat(brut)["owasp"] == "A05"
    for faux in ("A99", "<script>", None, 5):
        assert central.nettoyer_constat(dict(brut, owasp=faux))["owasp"] == ""
    assert central.nettoyer_constat({k: v for k, v in brut.items() if k != "owasp"})["owasp"] == ""
    etape = central.nettoyer_etape({"num": 5, "nom": "Règles Semgrep", "statut": "ok", "code": 0, "duree_s": 1.0,
                                    "constats": [], "avertissements": [brut]})
    assert etape["avertissements"][0]["owasp"] == "A05"
    with pytest.raises(ValueError):
        central.nettoyer_etape({"num": 5, "nom": "x", "statut": "ok", "avertissements": [brut] * 101})
    with pytest.raises(ValueError):
        central.nettoyer_etape({"num": 5, "nom": "x", "statut": "ok", "avertissements": "oups"})


def evenement_owasp(**extra):
    constat = {"fichier": "src/a.py", "ligne": 3, "regle": "securegate-owasp-a05-eval-exec", "description": "d<b>",
               "correctif": "c", "gravite": "Haute", "owasp": "A05"}
    avert = dict(constat, regle="securegate-owasp-a10-erreur-avalee", owasp="A10", gravite="Moyenne")
    etape = {"num": 5, "nom": "Règles Semgrep", "statut": "echec", "code": 40, "duree_s": 1.0, "constats": [constat],
             "avertissements": [avert], "detail": "x"}
    ev = {"date": datetime.now().isoformat(timespec="seconds"), "source": "pre-push", "projet": "boutique",
          "branche": "main", "auteur": "Sara", "commit_hash": "abc1234", "message": "m", "fichiers": [],
          "verdict": "BLOQUEE", "code": 40, "etape_bloquante": "5/5 Règles Semgrep", "duree_s": 1.0, "options": {},
          "etapes": [etape], "trace": "t", "detail": None}
    ev.update(extra)
    return ev


@pytest.fixture
def navigateur(tmp_path):
    base = tmp_path / "j.db"
    journal.enregistrer(base, evenement_owasp())
    return tableau.create_app(db_path=base).test_client()


def test_page_owasp_liste_les_dix_categories_et_compte_les_alertes(navigateur):
    reponse = navigateur.get("/owasp")
    assert reponse.status_code == 200
    page = reponse.get_data(as_text=True)
    for code in owasp.CATEGORIES:
        assert code in page
    assert "Injection" in page and "ne détecte pas" in page
    assert re.search(r"A05</strong> Injection</td>.*?<td>1</td>\s*<td>0</td>", page, re.S)
    assert re.search(r"A10</strong>.*?<td>0</td>\s*<td>1</td>", page, re.S)
    assert 'href="/owasp"' in page


def test_page_owasp_vide_et_filtres(tmp_path):
    client = tableau.create_app(db_path=tmp_path / "vide.db").test_client()
    assert client.get("/owasp").status_code == 200
    assert client.get("/owasp?projet=inconnu&origine=pre-push").status_code == 200


def test_detail_affiche_categorie_et_avertissement_sans_injection_html(navigateur):
    page = navigateur.get("/evenement/1").get_data(as_text=True)
    assert "A05:2025 Injection" in page and "A10:2025" in page
    assert "Avertissement" in page
    assert "d<b>" not in page and "d&lt;b&gt;" in page


def test_dashboard_demo_et_api_restent_fonctionnels(tmp_path):
    client = tableau.create_app(db_path=tmp_path / "d.db", demo=True).test_client()
    assert client.get("/owasp").status_code == 200 and client.get("/analyse").status_code == 200


# --- l'exemple vulnérable : une faille par catégorie ----------------------------------------------------

@pytestmark_semgrep
def test_exemple_owasp_declenche_les_dix_categories(isole, tmp_path):
    client = tmp_path / "vitrine"
    shutil.copytree(RACINE / "examples" / "projet-owasp", client)
    subprocess.run(["git", "init", "-q"], cwd=client, check=True)
    assert devsecops.main(["--cible", str(client), "--keep-going"]) == 30
    with journal.connexion(tmp_path / "rapports" / "securegate.db") as connexion:
        etapes = json.loads(connexion.execute("SELECT etapes FROM evenements").fetchone()["etapes"])
    categories = {c["owasp"] for e in etapes for c in e["constats"] + e.get("avertissements", [])}
    assert categories == set(owasp.CATEGORIES)


@pytestmark_semgrep
def test_exemple_sain_n_a_aucun_avertissement(isole, tmp_path, capsys):
    client = tmp_path / "sain"
    shutil.copytree(RACINE / "examples" / "projet-sain", client, ignore=shutil.ignore_patterns("__pycache__"))
    subprocess.run(["git", "init", "-q"], cwd=client, check=True)
    assert devsecops.main(["--cible", str(client)]) == 0
    sortie = capsys.readouterr().out
    assert "LIVRAISON AUTORISÉE" in sortie and "avertissement" not in sortie.lower()
