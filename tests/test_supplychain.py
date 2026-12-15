"""Tests de l'étape 6.3 : contrôles de chaîne d'approvisionnement (paquets suspects, imports non déclarés, OSV, PyPI)."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scripts import supplychain as cli
from security import dependances, supplychain

RACINE = Path(__file__).resolve().parent.parent


def projet(tmp_path, requirements="Flask==3.1.3\n", **fichiers):
    (tmp_path / "requirements.txt").write_text(requirements, encoding="utf-8")
    for nom, contenu in fichiers.items():
        nom = nom.replace("__", "/")
        chemin = tmp_path / (nom if "." in nom.rsplit("/", 1)[-1] else nom + ".py")
        chemin.parent.mkdir(parents=True, exist_ok=True)
        chemin.write_text(contenu, encoding="utf-8")
    return tmp_path


def regles(constats):
    return sorted(c["regle"] for c in constats)


# ------------------------------------------------------------ hors ligne : typosquatting

def test_nom_a_une_lettre_d_un_paquet_connu_est_suspect(tmp_path):
    projet(tmp_path, "reqeusts==2.0.0\ndjanga==1.0\nFlask==3.1.3\npyaml==1.0\n")
    constats = supplychain.controler_typosquatting(supplychain.paquets_declares(tmp_path))
    assert sorted(c["description"].split("«")[1].split("»")[0].strip() for c in constats) == ["djanga", "pyaml", "reqeusts"]
    assert all(c["gravite"] == "Haute" and c["owasp"] == "A03" for c in constats)
    assert "requests" in [c for c in constats if "reqeusts" in c["description"]][0]["description"]


def test_paquets_connus_et_noms_eloignes_ne_sont_pas_suspects(tmp_path):
    projet(tmp_path, "requests==2.32.0\nFlask==3.1.3\nflask-limiter==3.0\nleft-pad-utils==1.0\npytest-cov==7.1.0\n")
    assert supplychain.controler_typosquatting(supplychain.paquets_declares(tmp_path)) == []


def test_un_paquet_legitime_peut_etre_autorise_dans_securegate_json(tmp_path):
    projet(tmp_path, "pyaml==1.0\n", **{"securegate.json": json.dumps({"supplychain": {"autorises": ["PyAML"]}})})
    assert supplychain.controler_hors_ligne(tmp_path) == []
    (tmp_path / "securegate.json").write_text("pas du json", encoding="utf-8")
    assert regles(supplychain.controler_hors_ligne(tmp_path)) == ["securegate-supplychain-typosquatting"]


def test_distance_compte_l_echange_de_deux_lettres_comme_une_erreur():
    assert supplychain.distance("reqeusts", "requests") == 1
    assert supplychain.distance("django", "django") == 0
    assert supplychain.distance("flask", "flasks") == 1
    assert supplychain.distance("flask", "numpy") > 2


# ------------------------------------------------------------ hors ligne : imports

def test_import_non_declare_est_signale_avec_le_fichier_et_la_ligne(tmp_path):
    projet(tmp_path, app__main="import os\nimport flask\nimport requests\nfrom numpy.linalg import inv\n")
    constats = supplychain.controler_imports(tmp_path, supplychain.paquets_declares(tmp_path))
    assert [(c["fichier"], c["ligne"]) for c in constats] == [("app/main.py", 3), ("app/main.py", 4)]
    assert all(c["regle"] == "securegate-supplychain-import-non-declare" and c["gravite"] == "Haute" for c in constats)
    assert "requests" in constats[0]["description"] and "numpy" in constats[1]["description"]


def test_modules_standard_locaux_relatifs_et_alias_ne_sont_pas_signales(tmp_path):
    projet(tmp_path, "PyYAML==6.0.2\nbeautifulsoup4==4.12.3\npytest==9.2.0\n",
           app__main="import os, sys, json\nimport yaml\nimport bs4\nfrom . import voisin\nfrom .voisin import x\n"
                     "from utilitaires import f\nimport _pytest\n",
           app__voisin="x = 1\n", utilitaires="def f(): pass\n")
    assert supplychain.controler_imports(tmp_path, supplychain.paquets_declares(tmp_path)) == []


def test_import_facultatif_dans_try_except_importerror_est_toleree(tmp_path):
    projet(tmp_path, app__a="try:\n    import orjson\nexcept ImportError:\n    orjson = None\n")
    assert supplychain.controler_imports(tmp_path, supplychain.paquets_declares(tmp_path)) == []
    projet(tmp_path, app__b="try:\n    import orjson\nexcept ValueError:\n    pass\n")
    assert len(supplychain.controler_imports(tmp_path, supplychain.paquets_declares(tmp_path))) == 1


def test_fichiers_illisibles_ou_dossiers_ignores_ne_cassent_pas_le_controle(tmp_path):
    projet(tmp_path, app__casse="def (:\n", **{".venv__lib__x.py": "import requests\n", "examples__e__x.py": "import requests\n"})
    (tmp_path / "app" / "binaire.py").write_bytes(b"\xff\xfe\x00import requests")
    assert supplychain.controler_imports(tmp_path, supplychain.paquets_declares(tmp_path)) == []


def test_projet_sans_requirements_n_est_pas_controle_par_les_imports(tmp_path):
    (tmp_path / "x.py").write_text("import requests\n", encoding="utf-8")
    assert supplychain.controler_imports(tmp_path, {}) == []


def test_les_controles_hors_ligne_sont_dans_la_chaine_owasp(tmp_path):
    projet(tmp_path, "reqeusts==2.0.0\n", app__main="import numpy\n")
    constats = dependances.controler(tmp_path)
    assert {"securegate-supplychain-typosquatting", "securegate-supplychain-import-non-declare"} <= set(regles(constats))
    assert all(c["owasp"] == "A03" for c in constats if c["regle"].startswith("securegate-supplychain"))


def test_securegate_lui_meme_n_a_ni_import_non_declare_ni_paquet_suspect():
    assert supplychain.controler_hors_ligne(RACINE) == []


# ------------------------------------------------------------ en ligne (réseau simulé)

def jours(n):
    return (datetime.now(timezone.utc) - timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")


def faux_reseau(osv=None, pypi=None, panne=None):
    """osv : {(nom, version): [ids]} ; pypi : {(nom, version): réponse JSON, ou None si absent}."""
    osv, pypi = osv or {}, pypi or {}

    def requete(url, corps=None):
        if panne and panne in url:
            raise supplychain.ErreurReseau(url + " -> panne simulée")
        if "osv.dev" in url:
            return {"results": [{"vulns": [{"id": i} for i in osv.get((q["package"]["name"], q["version"]), [])]}
                                for q in corps["queries"]]}
        nom, version = url.split("/pypi/")[1].split("/")[:2]
        cle = (nom, version)
        if cle in pypi:
            return pypi[cle]
        return {"urls": [{"upload_time_iso_8601": jours(400)}], "info": {"yanked": False}}
    return requete


def test_paquet_signale_malveillant_par_osv_bloque(tmp_path):
    projet(tmp_path, "Flask==3.1.3\nfaux-paquet==1.0.0\n")
    constats, bilan, erreurs = supplychain.controler_en_ligne(
        tmp_path, faux_reseau(osv={("faux-paquet", "1.0.0"): ["MAL-2025-1234"], ("Flask", "3.1.3"): ["GHSA-aaaa"]}))
    assert regles(constats) == ["securegate-supplychain-paquet-malveillant"] and constats[0]["gravite"] == "Haute"
    assert "MAL-2025-1234" in constats[0]["description"] and erreurs == []
    assert {e["nom"]: e["statut"] for e in bilan} == {"Flask": "ok", "faux-paquet": "malveillant"}


def test_avis_non_malveillants_sont_comptes_mais_ne_bloquent_pas_ici(tmp_path):
    projet(tmp_path)
    constats, bilan, _ = supplychain.controler_en_ligne(tmp_path, faux_reseau(osv={("Flask", "3.1.3"): ["GHSA-1", "PYSEC-2"]}))
    assert constats == [] and bilan[0]["avis"] == ["GHSA-1", "PYSEC-2"]


def test_version_inexistante_ou_retiree_bloque_et_version_recente_avertit(tmp_path):
    projet(tmp_path, "a==1.0\nb==2.0\nc==3.0\nd==4.0\n")
    pypi = {("a", "1.0"): None,
            ("b", "2.0"): {"urls": [{"upload_time_iso_8601": jours(300)}], "info": {"yanked": True, "yanked_reason": "compromis"}},
            ("c", "3.0"): {"urls": [{"upload_time_iso_8601": jours(2)}], "info": {"yanked": False}},
            ("d", "4.0"): {"urls": [{"upload_time_iso_8601": jours(7)}], "info": {"yanked": False}}}
    constats, bilan, _ = supplychain.controler_en_ligne(tmp_path, faux_reseau(pypi=pypi))
    par_regle = {c["regle"]: c for c in constats}
    assert set(par_regle) == {"securegate-supplychain-version-introuvable", "securegate-supplychain-version-retiree",
                              "securegate-supplychain-version-recente"}
    assert par_regle["securegate-supplychain-version-introuvable"]["gravite"] == "Haute"
    assert par_regle["securegate-supplychain-version-retiree"]["gravite"] == "Haute" and "compromis" in par_regle["securegate-supplychain-version-retiree"]["description"]
    assert par_regle["securegate-supplychain-version-recente"]["gravite"] == "Moyenne"
    assert {e["nom"]: e["statut"] for e in bilan} == {"a": "introuvable", "b": "retiree", "c": "recente", "d": "ok"}


def test_panne_reseau_est_signalee_et_bloque_seulement_si_exigee(tmp_path):
    projet(tmp_path)
    code, _, bilan, erreurs = supplychain.lancer(tmp_path, faux_reseau(panne="osv.dev"))
    assert code == 0 and erreurs and "OSV" in erreurs[0]
    code, _, _, _ = supplychain.lancer(tmp_path, faux_reseau(panne="osv.dev"), exiger_reseau=True)
    assert code == 1
    code, _, bilan, erreurs = supplychain.lancer(tmp_path, faux_reseau(panne="pypi.org"), exiger_reseau=True)
    assert code == 1 and bilan[0]["statut"] == "non-controle"


def test_reponse_osv_incomplete_est_refusee(tmp_path):
    projet(tmp_path, "Flask==3.1.3\nJinja2==3.1.6\n")
    paquets = supplychain.paquets_epingles(tmp_path)

    def tronquee(url, corps=None):
        return {"results": [{}]}
    try:
        supplychain.interroger_osv(paquets, tronquee)
    except supplychain.ErreurReseau as erreur:
        assert "incomplète" in str(erreur)
    else:
        raise AssertionError("une réponse OSV tronquée aurait dû être refusée")


def test_requetes_reseau_n_acceptent_que_https_et_des_noms_sains():
    for adresse in ("http://pypi.org/pypi/x/1/json", "file:///etc/passwd", "ftp://x/y"):
        try:
            supplychain._requete(adresse)
        except supplychain.ErreurReseau:
            pass
        else:
            raise AssertionError(adresse)
    for nom, version in (("../../etc", "1"), ("x", "1/../2"), ("x y", "1"), ("x", "1?a=b")):
        try:
            supplychain.informations_pypi(nom, version, lambda url, corps=None: {})
        except supplychain.ErreurReseau:
            pass
        else:
            raise AssertionError((nom, version))


# ------------------------------------------------------------ commande

def test_commande_ecrit_les_rapports_et_retourne_1_si_blocage(tmp_path, capsys):
    projet(tmp_path, "Flask==3.1.3\nfaux-paquet==1.0.0\n")
    reseau = faux_reseau(osv={("faux-paquet", "1.0.0"): ["MAL-2025-1"]})
    code = cli.main(["--cible", str(tmp_path), "--exiger-reseau"], reseau)
    sortie = capsys.readouterr().out
    assert code == 1 and "BLOQUÉ" in sortie and "::error title=Supply chain securegate-supplychain-paquet-malveillant::" in sortie
    rapport = json.loads((tmp_path / "rapports" / "supplychain" / "rapport.json").read_text(encoding="utf-8"))
    assert rapport["code"] == 1 and {b["nom"] for b in rapport["bibliotheques"]} == {"Flask", "faux-paquet"}
    assert "faux-paquet" in (tmp_path / "rapports" / "supplychain" / "rapport.md").read_text(encoding="utf-8")


def test_commande_projet_sain_retourne_0_et_avertit_sans_bloquer(tmp_path, capsys):
    projet(tmp_path, "Flask==3.1.3\nrecent==1.0\n")
    pypi = {("recent", "1.0"): {"urls": [{"upload_time_iso_8601": jours(1)}], "info": {"yanked": False}}}
    code = cli.main(["--cible", str(tmp_path)], faux_reseau(pypi=pypi))
    sortie = capsys.readouterr().out
    assert code == 0 and "aucun blocage" in sortie and "::warning title=Supply chain securegate-supplychain-version-recente" in sortie


def test_commande_erreurs_d_usage(tmp_path, capsys):
    assert cli.main(["--cible", str(tmp_path)], faux_reseau()) == 2
    assert cli.main(["--option-inconnue"], faux_reseau()) == 2


def test_annotations_echappent_les_retours_a_la_ligne():
    from scripts.trivy_rapport import annotation
    ligne = annotation("error", "t:itre,", "a\n::error::faux\r100%")
    assert "\n" not in ligne and "\r" not in ligne and ligne.startswith("::error title=t%3Aitre%2C::")
    assert "100%25" in ligne
