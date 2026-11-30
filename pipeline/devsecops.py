#!/usr/bin/env python3
"""SecureGate : orchestrateur de la chaîne de contrôles (arrêt au premier échec)."""
import shutil
import subprocess
import sys
import time
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
PY = sys.executable
NB_ETAPES = 5


def outil(nom):
    """Cherche un outil installé à côté de Python (venv), puis dans le PATH."""
    local = Path(PY).parent / nom
    if local.exists():
        return str(local)
    return shutil.which(nom)


def etapes():
    semgrep = outil("semgrep")
    commande_semgrep = None
    if semgrep:
        commande_semgrep = [semgrep, "--config", "security/semgrep/rules.yml", "--metrics=off",
                            "--disable-version-check", "--error", "--quiet", "app"]
    return [
        {"num": 1, "nom": "Tests fonctionnels", "code": 10,
         "cmd": [PY, "-m", "pytest", "-q", "--cov=app", "--cov-fail-under=80"]},
        {"num": 3, "nom": "Détection de secrets", "code": 20,
         "cmd": [PY, "security/secret_scan.py", "app"]},
        {"num": 4, "nom": "Analyse Bandit", "code": 30,
         "cmd": [PY, "-m", "bandit", "-r", "app", "-ll", "-q"]},
        {"num": 5, "nom": "Règles Semgrep", "code": 40, "cmd": commande_semgrep},
    ]


def executer(etape):
    """Retourne (réussite, sortie). réussite vaut None si l'outil est introuvable."""
    if etape["cmd"] is None:
        return None, "Outil introuvable : lancez « make setup »."
    resultat = subprocess.run(etape["cmd"], capture_output=True, text=True, cwd=RACINE)
    return resultat.returncode == 0, (resultat.stdout + resultat.stderr).strip()


def extrait(sortie, maximum=25):
    lignes = sortie.splitlines()[-maximum:]
    return "\n".join("    " + ligne for ligne in lignes)


def main():
    print("SecureGate : chaîne de contrôles\n")
    for etape in etapes():
        debut = time.perf_counter()
        reussite, sortie = executer(etape)
        duree = time.perf_counter() - debut
        titre = ("[%d/%d] %s " % (etape["num"], NB_ETAPES, etape["nom"])).ljust(38, ".")
        if reussite is None:
            print("%s ENVIRONNEMENT" % titre)
            print(extrait(sortie))
            print("\nLIVRAISON BLOQUÉE : environnement incomplet (code 2)")
            return 2
        if reussite:
            print("%s OK (%.1f s)" % (titre, duree))
            continue
        print("%s ÉCHEC (code %d)" % (titre, etape["code"]))
        print(extrait(sortie))
        print("\nLIVRAISON BLOQUÉE : étape %d, %s (code %d)" % (etape["num"], etape["nom"], etape["code"]))
        return etape["code"]
    print("\nLIVRAISON AUTORISÉE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
