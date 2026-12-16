#!/usr/bin/env python3
"""Produit l'inventaire des dépendances du projet (SBOM, format CycloneDX 1.6) à partir d'un fichier requirements.

Un SBOM (Software Bill of Materials) est la « liste des ingrédients » d'un logiciel : chaque paquet avec sa version exacte.
Il sert à savoir, le jour où une faille est publiée, si le projet est concerné (c'est ce que fera Trivy à l'étape suivante).

Usage : python scripts/sbom.py [--requirements requirements.txt] [--sortie rapports/sbom/sbom.cdx.json] [--nom NOM]
Codes de retour : 0 SBOM produit ; 1 générateur en échec ; 2 fichier requirements introuvable ; 3 dépendance non épinglée.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

SORTIE_DEFAUT = "rapports/sbom/sbom.cdx.json"
VERSION_SPEC = "1.6"
LIGNE_EPINGLEE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9._+!*-]+)")


def normaliser(nom):
    """Nom de paquet selon la norme PEP 503 : minuscules, séparateurs unifiés."""
    return re.sub(r"[-_.]+", "-", nom).lower()


def lire_requirements(chemin, vus=None):
    """(épinglées, libres) : {nom normalisé: version} et liste des lignes sans version exacte (fichiers « -r » inclus)."""
    epinglees, libres = {}, []
    chemin = Path(chemin).resolve()
    vus = (vus or set()) | {chemin}
    for brut in chemin.read_text(encoding="utf-8").splitlines():
        ligne = brut.split(" #")[0].strip()
        inclus = re.match(r"^(?:-r|--requirement)[ =]+(\S+)$", ligne)
        if inclus and (chemin.parent / inclus.group(1)).resolve() not in vus and (chemin.parent / inclus.group(1)).is_file():
            e, l = lire_requirements(chemin.parent / inclus.group(1), vus)
            epinglees.update(e)
            libres += l
            continue
        if not ligne or ligne.startswith(("#", "-")):
            continue
        ligne = ligne.split(";")[0].strip()
        m = LIGNE_EPINGLEE.match(ligne)
        if m:
            epinglees[normaliser(m.group(1))] = m.group(2)
        else:
            libres.append(ligne)
    return epinglees, libres


def version_du_projet():
    try:
        r = subprocess.run(["git", "describe", "--tags", "--always"], capture_output=True, text=True, timeout=10)
        return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else "dev"
    except (OSError, subprocess.SubprocessError):
        return "dev"


def produire(requirements, sortie, nom):
    epinglees, libres = lire_requirements(requirements)
    if libres:
        print("ERREUR : dépendance(s) sans version exacte, donc impossible de les inventorier : " + ", ".join(libres))
        print("         Écrivez la version exacte (par exemple flask==3.1.3) dans " + str(requirements))
        return 3
    sortie.parent.mkdir(parents=True, exist_ok=True)
    r = subprocess.run([sys.executable, "-m", "cyclonedx_py", "requirements", str(requirements), "--of", "JSON",
                        "--sv", VERSION_SPEC, "--mc-type", "application", "-o", str(sortie)],
                       capture_output=True, text=True)
    if r.returncode != 0 or not sortie.is_file():
        print("ERREUR : le générateur CycloneDX a échoué (installé ? « pip install -r requirements-dev.txt »)")
        print((r.stderr or r.stdout).strip()[-800:])
        return 1
    sbom = json.loads(sortie.read_text(encoding="utf-8"))
    sbom["metadata"]["component"] = {"type": "application", "bom-ref": "racine", "name": nom, "version": version_du_projet()}
    trouvees = {c["purl"] for c in sbom["components"] if "purl" in c}
    manquantes = [n for n, v in epinglees.items() if "pkg:pypi/%s@%s" % (n, v) not in trouvees]
    if manquantes or len(sbom["components"]) != len(epinglees):
        print("ERREUR : le SBOM ne correspond pas au fichier requirements (absents : %s)" % ", ".join(manquantes or ["?"]))
        return 1
    sortie.write_text(json.dumps(sbom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("SBOM CycloneDX %s : %d composants (%s)" % (VERSION_SPEC, len(sbom["components"]), requirements))
    for composant in sorted(sbom["components"], key=lambda c: c["name"].lower()):
        print("  %-22s %s" % (composant["name"], composant["version"]))
    print("Fichier : %s" % sortie)
    return 0


def main(argv=None):
    analyseur = argparse.ArgumentParser(description="Inventaire des dépendances (SBOM CycloneDX)")
    analyseur.add_argument("--requirements", default="requirements.txt")
    analyseur.add_argument("--sortie", default=SORTIE_DEFAUT)
    analyseur.add_argument("--nom", default=None, help="nom du projet (défaut : nom du dossier courant)")
    args = analyseur.parse_args(argv)
    requirements = Path(args.requirements)
    if not requirements.is_file():
        print("ERREUR : fichier introuvable : %s" % requirements)
        return 2
    return produire(requirements, Path(args.sortie), args.nom or Path.cwd().name)


if __name__ == "__main__":
    sys.exit(main())
