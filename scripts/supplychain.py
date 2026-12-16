#!/usr/bin/env python3
"""Contrôle de la chaîne d'approvisionnement : « python scripts/supplychain.py [--cible .] [--exiger-reseau] ».

Pour chaque bibliothèque épinglée du projet : avis OSV (dont paquets malveillants), âge de la version, version retirée.
Plus les contrôles hors ligne : importations non déclarées et typosquatting.
Écrit rapports/supplychain/rapport.md et rapport.json. Code de sortie : 0 aucun blocage, 1 blocage (gravité Haute, ou
réseau indisponible avec --exiger-reseau), 2 erreur d'usage.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from security import supplychain  # noqa: E402
from scripts.trivy_rapport import annotation  # noqa: E402


def main(argv=None, requete=supplychain._requete):
    parseur = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parseur.add_argument("--cible", default=".", help="dossier du projet (défaut : dossier courant)")
    parseur.add_argument("--sortie", default=None, help="dossier des rapports (défaut : <cible>/rapports/supplychain)")
    parseur.add_argument("--exiger-reseau", action="store_true",
                         help="traiter l'impossibilité d'interroger OSV/PyPI comme un blocage (à utiliser en CI)")
    parseur.add_argument("--seuil-jours", type=int, default=supplychain.SEUIL_JOURS)
    try:
        args = parseur.parse_args(argv)
    except SystemExit as sortie:
        return 2 if sortie.code else 0
    cible = Path(args.cible)
    if not supplychain.fichiers_de_dependances(cible):
        print("Aucun requirements*.txt dans %s : rien à contrôler." % cible)
        return 2
    code, constats, bilan, erreurs = supplychain.lancer(cible, requete, args.exiger_reseau, args.seuil_jours)
    texte = supplychain.rapport_markdown(constats, bilan, erreurs, args.exiger_reseau)
    sortie = Path(args.sortie) if args.sortie else cible / "rapports" / "supplychain"
    sortie.mkdir(parents=True, exist_ok=True)
    (sortie / "rapport.md").write_text(texte, encoding="utf-8")
    (sortie / "rapport.json").write_text(json.dumps(
        {"code": code, "constats": constats, "bibliotheques": bilan, "erreurs": erreurs}, ensure_ascii=False, indent=2),
        encoding="utf-8")
    print(texte)
    for c in constats:
        niveau = "error" if c["gravite"] == "Haute" else "warning"
        print(annotation(niveau, "Supply chain " + c["regle"], c["description"][:300]))
    for erreur in erreurs:
        print(annotation("error" if args.exiger_reseau else "warning", "Supply chain réseau", erreur))
    return code


if __name__ == "__main__":
    sys.exit(main())
