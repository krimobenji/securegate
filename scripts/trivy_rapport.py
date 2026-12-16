#!/usr/bin/env python3
"""Décision SecureGate sur les rapports Trivy (JSON) : « python scripts/trivy_rapport.py rapport.json [...] ».

Règle des dépendances Python : toute CRITICAL ou HIGH bloque (code 1), même sans correctif (on peut changer de bibliothèque).
Règle de l'image Docker (option --image) : une CRITICAL ou HIGH bloque si un correctif existe (il suffit de reconstruire
l'image) ; sans correctif publié, elle ne bloque pas mais s'affiche dans un avertissement séparé « à surveiller ».
MEDIUM, LOW et UNKNOWN sont toujours des avertissements bien visibles.
Un rapport illisible ou absent BLOQUE aussi (code 1) : un scanner qui n'a pas tourné ne prouve rien.
Les exceptions justifiées (avec date d'expiration) se déclarent dans .trivyignore.yaml, appliqué par Trivy lui-même.
La synthèse en Markdown est ajoutée à $GITHUB_STEP_SUMMARY quand cette variable existe.
"""
import argparse
import json
import os
import sys
from pathlib import Path

BLOQUANTES = ("CRITICAL", "HIGH")
AVERTISSEMENTS = ("MEDIUM", "LOW", "UNKNOWN")
ORDRE = {s: i for i, s in enumerate(BLOQUANTES + AVERTISSEMENTS)}


def annotation(niveau, titre, message):
    """Ligne de commande de workflow GitHub ; %, retours à la ligne et « : » sont échappés car le texte vient de rapports tiers."""
    def echapper(t, propriete=False):
        t = str(t).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        return t.replace(":", "%3A").replace(",", "%2C") if propriete else t
    return "::%s title=%s::%s" % (niveau, echapper(titre, True), echapper(message))


def lire(chemin):
    """(liste de vulnérabilités, erreur) d'un rapport Trivy."""
    try:
        donnees = json.loads(Path(chemin).read_text(encoding="utf-8"))
    except (OSError, ValueError) as erreur:
        return [], "rapport illisible (%s) : %s" % (chemin, erreur)
    if not isinstance(donnees, dict) or "Results" not in donnees and "SchemaVersion" not in donnees:
        return [], "rapport Trivy invalide : " + str(chemin)
    trouvees = []
    for resultat in donnees.get("Results") or []:
        for v in resultat.get("Vulnerabilities") or []:
            trouvees.append({
                "id": v.get("VulnerabilityID", "?"), "paquet": v.get("PkgName", "?"), "installee": v.get("InstalledVersion", "?"),
                "corrigee": v.get("FixedVersion") or "", "gravite": (v.get("Severity") or "UNKNOWN").upper(),
                "titre": v.get("Title") or "", "cible": resultat.get("Target", ""), "url": v.get("PrimaryURL") or ""})
    trouvees.sort(key=lambda v: (ORDRE.get(v["gravite"], 99), v["paquet"], v["id"]))
    return trouvees, None


def est_bloquante(v, image=False):
    """CRITICAL/HIGH ; pour l'image, seulement si une version corrigée existe."""
    return v["gravite"] in BLOQUANTES and (not image or bool(v["corrigee"]))


def classer(vulnerabilites, image=False):
    """(bloquantes, graves sans correctif (image seulement), autres)."""
    bloquantes = [v for v in vulnerabilites if est_bloquante(v, image)]
    sans_correctif = [v for v in vulnerabilites if v["gravite"] in BLOQUANTES and not est_bloquante(v, image)]
    autres = [v for v in vulnerabilites if v["gravite"] not in BLOQUANTES]
    return bloquantes, sans_correctif, autres


def tableau(vulnerabilites):
    lignes = ["| Gravité | Paquet | Installée | Corrigée dans | Avis |", "|---|---|---|---|---|"]
    for v in vulnerabilites:
        lignes.append("| %s | %s | %s | %s | %s |" % (v["gravite"], v["paquet"], v["installee"], v["corrigee"] or "aucun correctif", v["id"]))
    return lignes


def synthese(nom, vulnerabilites, erreur, image=False):
    if erreur:
        return ["### %s : ERREUR" % nom, "", erreur, ""]
    bloquantes, sans_correctif, autres = classer(vulnerabilites, image)
    regle = "CRITICAL/HIGH corrigeables" if image else "CRITICAL/HIGH"
    lignes = ["### %s : %s" % (nom, "BLOQUÉ (%d %s)" % (len(bloquantes), regle) if bloquantes else "aucune " + regle), ""]
    if bloquantes:
        lignes += ["**Bloquant** : corriger en passant à la version indiquée%s, ou documenter une exception dans .trivyignore.yaml."
                   % (" (reconstruire l'image)" if image else ""), ""]
        lignes += tableau(bloquantes) + [""]
    if sans_correctif:
        lignes += ["> [!WARNING]",
                   "> **AVERTISSEMENT : %d vulnérabilité(s) CRITICAL/HIGH SANS CORRECTIF publié dans l'image.** "
                   "Non bloquantes car impossibles à corriger aujourd'hui ; elles bloqueront dès qu'un correctif sera publié. "
                   "À surveiller." % len(sans_correctif), ""]
        lignes += tableau(sans_correctif) + [""]
    if autres:
        lignes += ["**AVERTISSEMENT : %d vulnérabilité(s) MEDIUM/LOW non bloquantes, à traiter.**" % len(autres), ""]
        lignes += tableau(autres) + [""]
    if not vulnerabilites:
        lignes += ["Aucune vulnérabilité connue.", ""]
    return lignes


def main(argv=None):
    parseur = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parseur.add_argument("rapports", nargs="+", help="un ou plusieurs rapports Trivy au format JSON")
    parseur.add_argument("--image", action="store_true",
                         help="rapport d'une image Docker : une CRITICAL/HIGH sans correctif avertit au lieu de bloquer")
    try:
        args = parseur.parse_args(argv)
    except SystemExit as sortie:
        return 2 if sortie.code else 0
    sortie_md, code = ["## Vulnérabilités connues (Trivy)", ""], 0
    for chemin in args.rapports:
        nom = Path(chemin).stem
        vulnerabilites, erreur = lire(chemin)
        sortie_md += synthese(nom, vulnerabilites, erreur, args.image)
        if erreur:
            code = 1
            print(annotation("error", "Trivy " + nom, erreur))
        for v in vulnerabilites:
            detail = "%s %s %s (corrigée dans : %s)" % (v["id"], v["paquet"], v["installee"], v["corrigee"] or "aucun correctif")
            if est_bloquante(v, args.image):
                code = 1
                print(annotation("error", "%s %s" % (v["gravite"], nom), detail))
            elif v["gravite"] in BLOQUANTES:
                print(annotation("warning", "%s SANS CORRECTIF %s" % (v["gravite"], nom), detail))
            else:
                print(annotation("warning", "%s %s" % (v["gravite"], nom), detail))
    texte = "\n".join(sortie_md) + "\n"
    print(texte)
    resume = os.environ.get("GITHUB_STEP_SUMMARY")
    if resume:
        with open(resume, "a", encoding="utf-8") as f:
            f.write(texte)
    return code


if __name__ == "__main__":
    sys.exit(main())
