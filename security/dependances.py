"""Contrôles OWASP qui portent sur les fichiers du projet plutôt que sur le code Python.

A03 (chaîne d'approvisionnement) : fichiers requirements*.txt (versions non épinglées, sources non sécurisées).
A06 (conception non sécurisée) : présence d'un document de modèle de menaces.

Chaque contrôle retourne des constats au même format que les autres étapes :
{"fichier", "ligne", "regle", "description", "correctif", "gravite", "owasp"}.
"""
import re
from pathlib import Path

MODELES_DE_MENACES = ("docs/modele_menaces.md", "docs/threat_model.md", "docs/threat-model.md", "THREAT_MODEL.md",
                      "SECURITY.md", "docs/SECURITY.md", "docs/securite.md")
LIMITE_FICHIERS = 20
PIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*===?\s*[A-Za-z0-9._+!*-]+")
HTTP_SIMPLE = re.compile(r"(?i)(--index-url|--extra-index-url|-i|--find-links|-f)[ =]+http://|git\+http://|^https?://")


def constat(fichier, ligne, regle, description, correctif, gravite, owasp):
    return {"fichier": fichier, "ligne": ligne, "regle": regle, "description": description,
            "correctif": correctif, "gravite": gravite, "owasp": owasp}


def fichiers_de_dependances(cible):
    """requirements*.txt à la racine du projet et dans un éventuel dossier requirements/ (pas dans les exemples ni les tests)."""
    cible = Path(cible)
    candidats = sorted(cible.glob("requirements*.txt")) + sorted((cible / "requirements").glob("*.txt"))
    return [c for c in candidats if c.is_file()][:LIMITE_FICHIERS]


def controler_dependances(cible):
    """A03 : lit chaque requirements*.txt et signale ce qui expose à une dépendance piégée."""
    cible = Path(cible)
    constats = []
    for chemin in fichiers_de_dependances(cible):
        nom = str(chemin.relative_to(cible))
        try:
            lignes = chemin.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for numero, brut in enumerate(lignes, start=1):
            ligne = brut.split(" #")[0].strip()
            if not ligne or ligne.startswith("#"):
                continue
            if HTTP_SIMPLE.search(ligne):
                constats.append(constat(
                    nom, numero, "securegate-owasp-a03-source-non-chiffree",
                    "dépendance ou dépôt de paquets récupéré en http:// (sans chiffrement) : le contenu peut être remplacé en route",
                    "Utiliser https:// pour tous les dépôts de paquets.", "Haute", "A03"))
                continue
            if re.match(r"(?i)(--extra-index-url|--trusted-host)\b", ligne):
                constats.append(constat(
                    nom, numero, "securegate-owasp-a03-source-supplementaire",
                    "dépôt de paquets supplémentaire ou hôte « de confiance » : un paquet public du même nom peut remplacer le vôtre (confusion de dépendances)",
                    "Utiliser un seul dépôt de paquets, ou épingler chaque paquet interne avec son empreinte (--hash).",
                    "Moyenne", "A03"))
                continue
            if ligne.startswith(("-r", "-c", "--requirement", "--constraint", "-e", "--editable", "-")):
                continue
            if not PIN.match(ligne) and "@" not in ligne:
                constats.append(constat(
                    nom, numero, "securegate-owasp-a03-dependance-non-epinglee",
                    "dépendance « %s » sans version exacte : une nouvelle version piégée serait installée sans que personne ne le voie" % ligne.split(";")[0].strip(),
                    "Écrire la version exacte (par exemple flask==3.1.3).", "Moyenne", "A03"))
    return constats


def controler_conception(cible):
    """A06 : un projet qui n'a jamais écrit ses menaces n'a probablement pas conçu sa sécurité."""
    cible = Path(cible)
    if any((cible / modele).is_file() for modele in MODELES_DE_MENACES):
        return []
    return [constat(
        "docs/modele_menaces.md", None, "securegate-owasp-a06-modele-de-menaces-absent",
        "aucun document de modèle de menaces : qui pourrait attaquer ce projet, par où, et comment s'en protège-t-on ?",
        "Créer docs/modele_menaces.md : les données à protéger, les attaquants possibles, les protections prévues.",
        "Moyenne", "A06")]


def controler(cible):
    from security import supplychain  # importé ici : supplychain réutilise les fonctions de ce fichier
    return controler_dependances(cible) + controler_conception(cible) + supplychain.controler_hors_ligne(cible)
