"""Configuration d'un projet contrôlé par SecureGate : fichier securegate.json, valeurs par défaut, détection.

SecureGate (le « moteur ») est installé une seule fois sur le poste. Chaque projet contrôlé (la « cible »)
peut contenir un petit fichier securegate.json, partagé avec toute l'équipe via Git, qui dit quoi contrôler.
Sans ce fichier, SecureGate devine : c'est le cas de `securegate check` sur un projet jamais initialisé.
"""
import json
import re
import shlex
import sys
from pathlib import Path

NOM_FICHIER = "securegate.json"
MOTIF_NOM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,99}$")
VERSION = 1
IGNORES = {".git", ".venv", "venv", "env", "node_modules", "__pycache__", "build", "dist", ".tox",
           ".mypy_cache", ".pytest_cache", "site-packages", ".idea", ".vscode"}
DOSSIERS_DE_TESTS = ("tests", "test")
DELAI_DEMARRAGE_DEFAUT = 15
NIVEAUX_OWASP = ("haute", "moyenne")  # gravité à partir de laquelle une alerte OWASP bloque la livraison
NIVEAU_OWASP_DEFAUT = "haute"
MOTIF_REGLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")


class ConfigInvalide(ValueError):
    """Le fichier securegate.json existe mais son contenu n'est pas utilisable."""


def contient_du_python(dossier):
    return any(not set(f.relative_to(dossier).parts[:-1]) & IGNORES for f in Path(dossier).rglob("*.py"))


def detecter_sources(cible):
    """Dossiers à contrôler : src/ ou app/ s'ils existent, sinon les paquets Python, sinon la racine."""
    cible = Path(cible)
    for nom in ("src", "app"):
        if (cible / nom).is_dir() and contient_du_python(cible / nom):
            return [nom]
    paquets = sorted(d.name for d in cible.iterdir()
                     if d.is_dir() and d.name not in IGNORES and d.name not in DOSSIERS_DE_TESTS
                     and not d.name.startswith(".") and (d / "__init__.py").exists())
    if paquets:
        return paquets
    if any(cible.glob("*.py")):
        return ["."]
    return []


def a_des_tests(cible):
    cible = Path(cible)
    dossiers = [cible] + [cible / nom for nom in DOSSIERS_DE_TESTS if (cible / nom).is_dir()]
    for dossier in dossiers:
        motifs = ("test_*.py", "*_test.py")
        trouves = dossier.glob(motifs[0]) if dossier == cible else dossier.rglob(motifs[0])
        autres = dossier.glob(motifs[1]) if dossier == cible else dossier.rglob(motifs[1])
        if any(trouves) or any(autres):
            return True
    return False


def python_de_la_cible(cible, moteur_python=None):
    """Interpréteur du projet (son .venv) s'il existe, sinon celui de SecureGate."""
    for nom in (".venv", "venv"):
        candidat = Path(cible) / nom / "bin" / "python"
        if candidat.exists():
            return str(candidat)
    return moteur_python or sys.executable


def nom_par_defaut(cible):
    """Nom du dossier, nettoyé pour pouvoir servir de nom de projet (ex. « Mon projet (copie) » -> « Mon projet -copie- »)."""
    nom = re.sub(r"[^A-Za-z0-9._ -]", "-", Path(cible).resolve().name).lstrip(" .-_")
    return nom[:100] or "projet"


def proposer(cible):
    """Configuration proposée à partir de ce que contient le projet."""
    cible = Path(cible)
    return {
        "version": VERSION,
        "nom": nom_par_defaut(cible),
        "sources": detecter_sources(cible),
        "tests": {"commande": "{python} -m pytest -q", "couverture_min": None} if a_des_tests(cible) else None,
        "demarrage": None,
        "owasp": {"niveau": NIVEAU_OWASP_DEFAUT, "ignorer": []},
    }


def _texte(valeur, cle, maximum=300):
    if not isinstance(valeur, str) or not valeur.strip() or len(valeur) > maximum:
        raise ConfigInvalide("« %s » doit être un texte non vide (%d caractères maximum)" % (cle, maximum))
    return valeur.strip()


def _commande(valeur, cle):
    texte = _texte(valeur, cle)
    try:
        shlex.split(texte)
    except ValueError:
        raise ConfigInvalide("« %s » : guillemets mal fermés dans la commande" % cle)
    return texte


def _source(cible, valeur):
    texte = _texte(valeur, "sources", 200)
    chemin = (Path(cible) / texte).resolve()
    try:
        chemin.relative_to(Path(cible).resolve())
    except ValueError:
        raise ConfigInvalide("« sources » : %r sort du projet" % texte)
    if not chemin.exists():
        raise ConfigInvalide("« sources » : le dossier %r n'existe pas dans le projet" % texte)
    return texte


def valider(cible, brut):
    """Retourne la configuration complète et vérifiée, ou lève ConfigInvalide avec un message clair."""
    if not isinstance(brut, dict):
        raise ConfigInvalide("le fichier doit contenir un objet JSON { ... }")
    inconnues = set(brut) - {"version", "nom", "sources", "tests", "demarrage", "owasp"}
    if inconnues:
        raise ConfigInvalide("clé(s) inconnue(s) : %s" % ", ".join(sorted(inconnues)))
    if brut.get("version", VERSION) != VERSION:
        raise ConfigInvalide("version %r non prise en charge (attendue : %d)" % (brut.get("version"), VERSION))
    base = proposer(cible)
    nom = _texte(brut["nom"], "nom", 100) if "nom" in brut else base["nom"]
    if not MOTIF_NOM.match(nom) or ".." in nom:
        raise ConfigInvalide("« nom » : lettres, chiffres, espaces, points, tirets et soulignés seulement (ex. boutique-api)")
    config = {"version": VERSION, "nom": nom}
    sources = brut["sources"] if "sources" in brut else base["sources"]
    if not isinstance(sources, list) or not sources or len(sources) > 20:
        raise ConfigInvalide("« sources » doit être une liste de 1 à 20 dossiers (ex. [\"src\"]) : aucun code Python à contrôler ?")
    config["sources"] = [_source(cible, s) for s in sources]

    tests = brut["tests"] if "tests" in brut else base["tests"]
    if tests is None:
        config["tests"] = None
    elif isinstance(tests, dict) and set(tests) <= {"commande", "couverture_min"}:
        couverture = tests.get("couverture_min")
        if couverture is not None and (isinstance(couverture, bool) or not isinstance(couverture, int) or not 1 <= couverture <= 100):
            raise ConfigInvalide("« tests.couverture_min » doit être un entier entre 1 et 100 (ou null)")
        config["tests"] = {"commande": _commande(tests.get("commande", "{python} -m pytest -q"), "tests.commande"),
                           "couverture_min": couverture}
    else:
        raise ConfigInvalide("« tests » doit être null ou { \"commande\": ..., \"couverture_min\": ... }")

    demarrage = brut.get("demarrage")
    if demarrage is None:
        config["demarrage"] = None
    elif isinstance(demarrage, dict) and set(demarrage) <= {"commande", "chemin", "delai_s"} and "commande" in demarrage:
        chemin = demarrage.get("chemin", "/")
        if not isinstance(chemin, str) or not chemin.startswith("/") or len(chemin) > 200:
            raise ConfigInvalide("« demarrage.chemin » doit commencer par / (ex. /health)")
        delai = demarrage.get("delai_s", DELAI_DEMARRAGE_DEFAUT)
        if isinstance(delai, bool) or not isinstance(delai, int) or not 1 <= delai <= 120:
            raise ConfigInvalide("« demarrage.delai_s » doit être un entier entre 1 et 120")
        config["demarrage"] = {"commande": _commande(demarrage["commande"], "demarrage.commande"),
                               "chemin": chemin, "delai_s": delai}
    else:
        raise ConfigInvalide("« demarrage » doit être null ou { \"commande\": \"... {port} ...\", \"chemin\": \"/health\" }")
    config["owasp"] = _owasp(brut.get("owasp"))
    return config


def _owasp(brut):
    """Réglage des contrôles OWASP : niveau qui bloque, et règles à ignorer (faux positifs assumés)."""
    if brut is None:
        return {"niveau": NIVEAU_OWASP_DEFAUT, "ignorer": []}
    if not isinstance(brut, dict) or not set(brut) <= {"niveau", "ignorer"}:
        raise ConfigInvalide("« owasp » doit être { \"niveau\": \"haute\" ou \"moyenne\", \"ignorer\": [...] }")
    niveau = brut.get("niveau", NIVEAU_OWASP_DEFAUT)
    if niveau not in NIVEAUX_OWASP:
        raise ConfigInvalide("« owasp.niveau » : « haute » (seules les alertes graves bloquent) ou « moyenne » (toutes bloquent)")
    ignorer = brut.get("ignorer", [])
    if (not isinstance(ignorer, list) or len(ignorer) > 50
            or not all(isinstance(r, str) and MOTIF_REGLE.match(r) for r in ignorer)):
        raise ConfigInvalide("« owasp.ignorer » doit être une liste de 50 identifiants de règles au plus "
                             "(ex. [\"securegate-owasp-a10-erreur-avalee\"])")
    return {"niveau": niveau, "ignorer": sorted(set(ignorer))}


def charger(cible):
    """Retourne (configuration, origine) : origine = 'securegate.json' ou 'détection automatique'."""
    fichier = Path(cible) / NOM_FICHIER
    if not fichier.exists():
        return valider(cible, {}), "détection automatique"
    try:
        brut = json.loads(fichier.read_text(encoding="utf-8"))
    except (OSError, ValueError) as erreur:
        raise ConfigInvalide("%s illisible : %s" % (NOM_FICHIER, erreur))
    return valider(cible, brut), NOM_FICHIER


def ecrire(cible, config):
    fichier = Path(cible) / NOM_FICHIER
    fichier.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return fichier


def commande(texte, python, port=None):
    """Découpe une commande en liste d'arguments (jamais de shell) en remplaçant {python} et {port}."""
    arguments = []
    for argument in shlex.split(texte):
        argument = argument.replace("{python}", python)
        if port is not None:
            argument = argument.replace("{port}", str(port))
        arguments.append(argument)
    return arguments
