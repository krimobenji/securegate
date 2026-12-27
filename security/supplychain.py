"""Contrôles de chaîne d'approvisionnement : que contiennent vraiment les bibliothèques que le projet utilise ?

Deux familles de contrôles, au même format de constats que les autres étapes
({"fichier", "ligne", "regle", "description", "correctif", "gravite", "owasp"}) :

* hors ligne (rapides, dans la chaîne locale, via dependances.controler) :
    - importation d'une bibliothèque qui n'est déclarée dans aucun requirements (confusion de dépendances) ;
    - nom de paquet à une lettre d'un paquet très connu (typosquatting : « reqeusts », « djanga »...) ;
* en ligne (CI, ou « python scripts/supplychain.py ») :
    - paquet signalé comme malveillant dans la base OSV (avis « MAL- ») ;
    - version retirée par son auteur (« yanked »), ou qui n'existe pas sur PyPI ;
    - version publiée depuis moins de 7 jours (la plupart des paquets piégés sont découverts en quelques jours).

Les vulnérabilités connues (CVE) et leur gravité sont traitées par Trivy (voir scripts/trivy_rapport.py).
"""
import ast
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from security.dependances import constat, fichiers_de_dependances

OWASP = "A03"
SEUIL_JOURS = 7
LIMITE_FICHIERS_PYTHON = 3000
TAILLE_MAX_FICHIER = 1_000_000
DELAI_RESEAU = 15
HOTE_OSV = "https://api.osv.dev/v1/querybatch"
HOTE_PYPI = "https://pypi.org/pypi/%s/%s/json"
NOM_PAQUET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!-]*$")
LIGNE_EPINGLEE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)")
DOSSIERS_IGNORES = {".git", ".venv", "venv", "env", "node_modules", "__pycache__", "site-packages", "build", "dist",
                    "examples", "rapports", ".tox", ".mypy_cache", ".pytest_cache", "owasp_cas"}

# Paquets très téléchargés : un nom qui leur ressemble sans être identique est suspect.
POPULAIRES = frozenset("""
requests urllib3 boto3 botocore setuptools certifi idna charset-normalizer typing-extensions python-dateutil s3transfer
packaging six pyyaml numpy pip wheel cryptography cffi pycparser attrs jmespath pyasn1 rsa click markupsafe jinja2
werkzeug flask itsdangerous blinker pytest pluggy iniconfig pytest-cov coverage pygments colorama pandas pytz tzdata
pillow scipy matplotlib django djangorestframework sqlalchemy psycopg2 psycopg2-binary pymysql mysqlclient redis celery
pydantic pydantic-core fastapi starlette uvicorn gunicorn httpx httpcore anyio sniffio h11 aiohttp multidict yarl
frozenlist aiosignal async-timeout beautifulsoup4 soupsieve lxml tqdm protobuf grpcio google-api-core googleapis-common-protos
google-auth cachetools pyparsing docutils wrapt decorator jsonschema pyjwt pyopenssl oauthlib requests-oauthlib
paramiko bcrypt pynacl tomli toml filelock platformdirs virtualenv distlib importlib-metadata zipp more-itertools
isort black flake8 pylint mccabe pycodestyle pyflakes mypy mypy-extensions bandit semgrep openpyxl xlrd jedi parso
ipython ipykernel traitlets tornado scikit-learn joblib threadpoolctl tensorflow torch keras transformers
sentry-sdk markdown mako alembic greenlet gevent pexpect ptyprocess regex emoji termcolor tabulate rich
python-dotenv dnspython email-validator marshmallow cython psutil docker websocket-client websockets
cyclonedx-bom cyclonedx-python-lib packageurl-python license-expression sortedcontainers py-serializable defusedxml
""".split())

# nom utilisé dans « import » -> nom du paquet quand ils diffèrent
ALIAS_IMPORT = {
    "yaml": "pyyaml", "PIL": "pillow", "cv2": "opencv-python", "bs4": "beautifulsoup4", "sklearn": "scikit-learn",
    "dateutil": "python-dateutil", "jwt": "pyjwt", "dotenv": "python-dotenv", "OpenSSL": "pyopenssl",
    "MySQLdb": "mysqlclient", "Crypto": "pycryptodome", "attr": "attrs", "serial": "pyserial", "git": "gitpython",
    "docx": "python-docx", "jose": "python-jose", "magic": "python-magic", "pkg_resources": "setuptools",
    "markdown": "markdown", "psycopg2": "psycopg2-binary", "google": "protobuf", "cyclonedx_py": "cyclonedx-bom",
    "cyclonedx": "cyclonedx-python-lib", "pytest_cov": "pytest-cov", "typing_extensions": "typing-extensions",
}


def normaliser(nom):
    """Nom de paquet tel que PyPI le compare : minuscules, « - » pour tout séparateur."""
    return re.sub(r"[-_.]+", "-", nom).lower()


def distance(a, b):
    """Nombre de modifications (ajout, retrait, remplacement, échange de deux lettres voisines) entre deux noms."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cout = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cout)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def lire_reglages(cible):
    """securegate.json -> clé « supplychain » : {"autorises": [paquets légitimes au nom proche d'un paquet connu]}."""
    try:
        donnees = json.loads((Path(cible) / "securegate.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"autorises": set()}
    reglage = donnees.get("supplychain") if isinstance(donnees, dict) else None
    autorises = reglage.get("autorises", []) if isinstance(reglage, dict) else []
    return {"autorises": {normaliser(str(nom)) for nom in autorises if isinstance(nom, str)}}


def paquets_declares(cible):
    """{nom normalisé: {"nom", "version" (ou None), "fichier", "ligne"}} pour tous les requirements du projet."""
    cible = Path(cible)
    declares = {}
    for chemin in fichiers_de_dependances(cible):
        try:
            lignes = chemin.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for numero, brut in enumerate(lignes, start=1):
            ligne = brut.split(" #")[0].strip()
            if not ligne or ligne.startswith(("#", "-")):
                continue
            ligne = ligne.split(";")[0].strip()
            epinglee = LIGNE_EPINGLEE.match(ligne)
            nu = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", ligne)
            if not nu:
                continue
            nom = epinglee.group(1) if epinglee else nu.group(1)
            declares.setdefault(normaliser(nom), {
                "nom": nom, "version": epinglee.group(2) if epinglee else None,
                "fichier": str(chemin.relative_to(cible)), "ligne": numero})
    return declares


def paquets_epingles(cible):
    """[(nom, version)] des paquets dont la version est exacte."""
    return [(p["nom"], p["version"]) for p in paquets_declares(cible).values() if p["version"]]


# ---------------------------------------------------------------- hors ligne

def controler_typosquatting(declares, autorises=frozenset()):
    constats = []
    for cle, p in declares.items():
        if cle in POPULAIRES or cle in autorises:
            continue
        proches = sorted((nom for nom in POPULAIRES if len(nom) >= 4 and distance(cle, nom) == 1),
                         key=lambda nom: (abs(len(nom) - len(cle)), nom))
        if proches:
            constats.append(constat(
                p["fichier"], p["ligne"], "securegate-supplychain-typosquatting",
                "le paquet « %s » ressemble à « %s », un paquet très utilisé : c'est la technique du typosquatting "
                "(un faux paquet au nom presque identique, qui vole des secrets à l'installation)" % (p["nom"], proches[0]),
                "Vérifier l'orthographe : si vous vouliez « %s », corrigez le nom. Si « %s » est bien le paquet voulu, "
                "ajoutez-le à securegate.json : {\"supplychain\": {\"autorises\": [\"%s\"]}}." % (proches[0], p["nom"], p["nom"]),
                "Haute", OWASP))
    return constats


def _imports_du_fichier(chemin):
    """{(nom racine, ligne)} des importations absolues, hors blocs « try ... except ImportError » (dépendances facultatives)."""
    try:
        arbre = ast.parse(chemin.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError, MemoryError, RecursionError):
        return set()
    facultatifs = set()
    for noeud in ast.walk(arbre):
        if isinstance(noeud, ast.Try):
            attrapes = " ".join(ast.dump(h.type) if h.type is not None else "ImportError" for h in noeud.handlers)
            if "ImportError" in attrapes or "ModuleNotFoundError" in attrapes:
                facultatifs.update(id(n) for corps in noeud.body for n in ast.walk(corps))
    trouves = set()
    for noeud in ast.walk(arbre):
        if id(noeud) in facultatifs:
            continue
        if isinstance(noeud, ast.Import):
            trouves.update((a.name.split(".")[0], noeud.lineno) for a in noeud.names)
        elif isinstance(noeud, ast.ImportFrom) and noeud.level == 0 and noeud.module:
            trouves.add((noeud.module.split(".")[0], noeud.lineno))
    return trouves


def fichiers_python(cible):
    cible = Path(cible)
    trouves = []
    for chemin in sorted(cible.rglob("*.py")):
        relatif = chemin.relative_to(cible).parts
        if any(p in DOSSIERS_IGNORES or p.endswith(".egg-info") for p in relatif[:-1]):
            continue
        try:
            if chemin.is_symlink() or chemin.stat().st_size > TAILLE_MAX_FICHIER:
                continue
        except OSError:
            continue
        trouves.append(chemin)
        if len(trouves) >= LIMITE_FICHIERS_PYTHON:
            break
    return trouves


def _modules_locaux(cible):
    cible = Path(cible)
    noms = set()
    for element in cible.iterdir():
        if element.is_dir() and element.name not in DOSSIERS_IGNORES and not element.name.startswith("."):
            noms.add(element.name)
        elif element.suffix == ".py":
            noms.add(element.stem)
    # un fichier importé depuis son propre dossier (scripts/sbom.py peut faire « import utilitaire »)
    for chemin in fichiers_python(cible):
        noms.add(chemin.stem)
        noms.add(chemin.parent.name)
    return noms


def _paquet_de(nom_import):
    nom = ALIAS_IMPORT.get(nom_import) or nom_import.lstrip("_")
    return normaliser(nom)


def controler_imports(cible, declares):
    """Toute bibliothèque importée doit être déclarée : sinon on installe « ce qui passe » (confusion de dépendances)."""
    cible = Path(cible)
    if not declares:
        return []
    stdlib = set(sys.stdlib_module_names)
    locaux = _modules_locaux(cible)
    try:
        from importlib.metadata import packages_distributions
        distributions = packages_distributions()
    except Exception:  # pragma: no cover - environnement sans métadonnées
        distributions = {}
    constats, deja = [], set()
    for chemin in fichiers_python(cible):
        for nom_import, ligne in sorted(_imports_du_fichier(chemin)):
            if nom_import in stdlib or nom_import in locaux or nom_import == "__future__":
                continue
            paquet = _paquet_de(nom_import)
            fournis = {normaliser(d) for d in distributions.get(nom_import, [])}
            if paquet in declares or fournis & declares.keys():
                continue
            relatif = str(chemin.relative_to(cible))
            if (relatif, nom_import) in deja:
                continue
            deja.add((relatif, nom_import))
            constats.append(constat(
                relatif, ligne, "securegate-supplychain-import-non-declare",
                "le code importe « %s » mais aucun requirements ne le déclare : la version installée dépend du hasard, "
                "et un faux paquet du même nom pourrait être installé à sa place" % nom_import,
                "Ajouter « %s==<version exacte> » à requirements.txt (ou supprimer l'importation inutile)." % paquet,
                "Haute", OWASP))
    return sorted(constats, key=lambda c: (c["fichier"], c["ligne"]))


def controler_hors_ligne(cible):
    declares = paquets_declares(cible)
    return (controler_typosquatting(declares, lire_reglages(cible)["autorises"])
            + controler_imports(cible, declares))


# ---------------------------------------------------------------- en ligne

class ErreurReseau(Exception):
    pass


def _requete(url, corps=None):
    if not url.startswith("https://"):
        raise ErreurReseau("adresse non chiffrée refusée : " + url)
    en_tetes = {"User-Agent": "SecureGate-supplychain", "Accept": "application/json"}
    donnees = None
    if corps is not None:
        donnees = json.dumps(corps).encode("utf-8")
        en_tetes["Content-Type"] = "application/json"
    demande = urllib.request.Request(url, data=donnees, headers=en_tetes)
    try:
        with urllib.request.urlopen(demande, timeout=DELAI_RESEAU) as reponse:  # nosec B310  # https vérifié ci-dessus
            return json.loads(reponse.read().decode("utf-8"))
    except urllib.error.HTTPError as erreur:
        if erreur.code == 404:
            return None
        raise ErreurReseau("%s -> HTTP %s" % (url, erreur.code))
    except (urllib.error.URLError, OSError, ValueError) as erreur:
        raise ErreurReseau("%s -> %s" % (url, erreur))


def interroger_osv(paquets, requete=_requete):
    """{(nom, version): [identifiants d'avis OSV]} : un identifiant « MAL- » désigne un paquet malveillant."""
    resultat = {}
    for debut in range(0, len(paquets), 500):
        lot = paquets[debut:debut + 500]
        reponse = requete(HOTE_OSV, {"queries": [
            {"package": {"name": nom, "ecosystem": "PyPI"}, "version": version} for nom, version in lot]})
        resultats = (reponse or {}).get("results")
        if not isinstance(resultats, list) or len(resultats) != len(lot):
            raise ErreurReseau("réponse OSV incomplète")
        for paquet, element in zip(lot, resultats):
            resultat[paquet] = sorted(v["id"] for v in (element or {}).get("vulns", []) if isinstance(v, dict) and "id" in v)
    return resultat


def informations_pypi(nom, version, requete=_requete):
    """{"existe", "retiree", "raison", "jours"} d'une version précise sur PyPI."""
    if not NOM_PAQUET.match(nom) or not VERSION.match(version):
        raise ErreurReseau("nom ou version invalide : %s %s" % (nom, version))
    donnees = requete(HOTE_PYPI % (nom, version))
    if donnees is None:
        return {"existe": False, "retiree": False, "raison": "", "jours": None}
    dates = []
    for fichier in donnees.get("urls", []):
        brut = fichier.get("upload_time_iso_8601") or ""
        try:
            dates.append(datetime.fromisoformat(brut.replace("Z", "+00:00")))
        except ValueError:
            continue
    info = donnees.get("info", {})
    jours = (datetime.now(timezone.utc) - min(dates)).days if dates else None
    return {"existe": True, "retiree": bool(info.get("yanked")), "raison": info.get("yanked_reason") or "", "jours": jours}


def controler_en_ligne(cible, requete=_requete, seuil_jours=SEUIL_JOURS):
    """(constats, bilan par bibliothèque, erreurs réseau)."""
    declares = paquets_declares(cible)
    paquets = [(p["nom"], p["version"]) for p in declares.values() if p["version"]]
    constats, erreurs, bilan = [], [], []
    avis = {}
    try:
        avis = interroger_osv(paquets, requete)
    except ErreurReseau as erreur:
        erreurs.append("base OSV : %s" % erreur)
    for nom, version in paquets:
        p = declares[normaliser(nom)]
        etat = {"nom": nom, "version": version, "avis": avis.get((nom, version)), "jours": None, "statut": "ok", "details": []}
        malveillants = [a for a in (avis.get((nom, version)) or []) if a.startswith("MAL-")]
        if malveillants:
            etat["statut"] = "malveillant"
            etat["details"].append("paquet malveillant : " + ", ".join(malveillants))
            constats.append(constat(
                p["fichier"], p["ligne"], "securegate-supplychain-paquet-malveillant",
                "%s %s est signalé comme MALVEILLANT dans la base OSV (%s)" % (nom, version, ", ".join(malveillants)),
                "Retirer ce paquet immédiatement, changer tous les secrets accessibles depuis les machines où il a été installé.",
                "Haute", OWASP))
        try:
            infos = informations_pypi(nom, version, requete)
        except ErreurReseau as erreur:
            erreurs.append("PyPI %s %s : %s" % (nom, version, erreur))
            etat["statut"] = "non-controle" if etat["statut"] == "ok" else etat["statut"]
            bilan.append(etat)
            continue
        etat["jours"] = infos["jours"]
        if not infos["existe"]:
            etat["statut"] = "introuvable"
            etat["details"].append("version absente de PyPI")
            constats.append(constat(
                p["fichier"], p["ligne"], "securegate-supplychain-version-introuvable",
                "%s %s n'existe pas sur PyPI : le nom est peut-être celui d'un paquet interne qu'un attaquant peut publier "
                "(confusion de dépendances), ou la version est mal écrite" % (nom, version),
                "Vérifier le nom et la version sur pypi.org.", "Haute", OWASP))
        elif infos["retiree"]:
            if etat["statut"] == "ok":
                etat["statut"] = "retiree"
            etat["details"].append("version retirée par son auteur" + (" : " + infos["raison"] if infos["raison"] else ""))
            constats.append(constat(
                p["fichier"], p["ligne"], "securegate-supplychain-version-retiree",
                "%s %s a été retirée par son auteur (« yanked »)%s : en général pour un défaut grave ou une compromission"
                % (nom, version, " : " + infos["raison"] if infos["raison"] else ""),
                "Passer à une version non retirée.", "Haute", OWASP))
        elif infos["jours"] is not None and infos["jours"] < seuil_jours:
            if etat["statut"] == "ok":
                etat["statut"] = "recente"
            etat["details"].append("publiée il y a %d jour(s)" % infos["jours"])
            constats.append(constat(
                p["fichier"], p["ligne"], "securegate-supplychain-version-recente",
                "%s %s a été publiée il y a %d jour(s) : trop récente pour que la communauté ait pu détecter un éventuel piège"
                % (nom, version, infos["jours"]),
                "Attendre %d jours avant d'adopter cette version, ou vérifier son contenu à la main." % seuil_jours,
                "Moyenne", OWASP))
        bilan.append(etat)
    return constats, bilan, erreurs


# ---------------------------------------------------------------- rapport

SYMBOLES = {"ok": "OK", "non-controle": "NON CONTRÔLÉ", "malveillant": "MALVEILLANT", "introuvable": "INTROUVABLE",
            "retiree": "RETIRÉE", "recente": "TROP RÉCENTE"}


def rapport_markdown(constats, bilan, erreurs, exiger_reseau):
    bloquants = [c for c in constats if c["gravite"] == "Haute"]
    avertissements = [c for c in constats if c["gravite"] != "Haute"]
    lignes = ["## Chaîne d'approvisionnement : %s" % ("BLOQUÉ" if bloquants or (exiger_reseau and erreurs) else "aucun blocage"), ""]
    if bilan:
        lignes += ["| Bibliothèque | Version | Âge de la version | Avis OSV | Verdict |", "|---|---|---|---|---|"]
        for e in bilan:
            age = "?" if e["jours"] is None else "%d j" % e["jours"]
            nb = "?" if e["avis"] is None else str(len(e["avis"]))
            lignes.append("| %s | %s | %s | %s | %s |" % (e["nom"], e["version"], age, nb, SYMBOLES.get(e["statut"], e["statut"])))
        lignes.append("")
    for titre, liste in (("Problèmes bloquants", bloquants), ("Avertissements", avertissements)):
        if liste:
            lignes += ["### " + titre, ""]
            lignes += ["- **%s** (%s:%s) : %s" % (c["regle"], c["fichier"], c["ligne"] or "-", c["description"]) for c in liste]
            lignes.append("")
    if erreurs:
        lignes += ["### Contrôles impossibles (réseau)", ""] + ["- " + e for e in erreurs] + [""]
    lignes.append("_Les CVE et leur gravité sont analysées par Trivy (voir le rapport Trivy du même run)._")
    return "\n".join(lignes) + "\n"


def lancer(cible, requete=_requete, exiger_reseau=False, seuil_jours=SEUIL_JOURS):
    """(code de sortie, constats, bilan, erreurs) : 1 si un constat de gravité Haute existe, ou si le réseau manque et qu'il est exigé."""
    hors_ligne = controler_hors_ligne(cible)
    en_ligne, bilan, erreurs = controler_en_ligne(cible, requete, seuil_jours)
    constats = hors_ligne + en_ligne
    code = 1 if any(c["gravite"] == "Haute" for c in constats) or (exiger_reseau and erreurs) else 0
    return code, constats, bilan, erreurs
