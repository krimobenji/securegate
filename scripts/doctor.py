#!/usr/bin/env python3
"""SecureGate doctor : diagnostic de l'environnement (étape 2 du lancement en deux étapes)."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
PY_VENV = RACINE / ".venv" / "bin" / "python"
PYTHON_MINIMUM = (3, 10)
MODULES = [("flask", "flask"), ("pytest", "pytest"), ("pytest_cov", "pytest-cov"), ("bandit", "bandit")]
INSTALLER = "Lancez : sh scripts/install.sh"


def executer(commande):
    """Lance une commande. Retourne (code, sortie) ou (None, '') si elle est introuvable."""
    try:
        r = subprocess.run([str(c) for c in commande], capture_output=True, text=True,
                           timeout=30, cwd=RACINE)
        return r.returncode, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired):
        return None, ""


def verifier_python():
    v = sys.version_info
    texte = "Python %d.%d.%d" % v[:3]
    if v[:2] >= PYTHON_MINIMUM:
        return ("OK", texte, "")
    return ("ERREUR", texte + " (3.10 minimum)", "Installez Python 3.10 ou plus récent.")


def verifier_git():
    code, sortie = executer(["git", "--version"])
    if code != 0:
        return ("ERREUR", "Git introuvable", "Sous Ubuntu : sudo apt install git")
    code_depot, _ = executer(["git", "rev-parse", "--is-inside-work-tree"])
    if code_depot != 0:
        return ("ATTENTION", "Ce dossier n'est pas un dépôt Git : les hooks sont inutilisables",
                "Récupérez le projet avec git clone, pas avec un fichier zip.")
    return ("OK", sortie + ", dépôt détecté", "")


def verifier_venv():
    if PY_VENV.exists():
        return ("OK", "Environnement virtuel .venv présent", "")
    return ("ERREUR", "Environnement virtuel .venv introuvable", INSTALLER)


def verifier_modules():
    if not PY_VENV.exists():
        return ("ERREUR", "Modules Python non vérifiables (pas de .venv)", INSTALLER)
    noms = [m for m, _ in MODULES]
    code, sortie = executer([PY_VENV, "-c",
                             "import importlib.util as u; print(','.join(m for m in %r if u.find_spec(m) is None))" % noms])
    if code != 0:
        return ("ERREUR", "Le Python du .venv ne démarre pas", INSTALLER)
    if sortie:
        return ("ERREUR", "Modules manquants : " + sortie, INSTALLER)
    return ("OK", "Modules : " + ", ".join(nom for _, nom in MODULES), "")


def verifier_semgrep():
    chemin = RACINE / ".venv" / "bin" / "semgrep"
    trouve = str(chemin) if chemin.exists() else shutil.which("semgrep")
    if not trouve:
        return ("ERREUR", "Semgrep introuvable", INSTALLER)
    version = "présent"
    if PY_VENV.exists():
        code, sortie = executer([PY_VENV, "-c", "import importlib.metadata as m; print(m.version('semgrep'))"])
        if code == 0 and sortie:
            version = sortie
    return ("OK", "Semgrep " + version, "")


def verifier_hooks():
    code, chemin = executer(["git", "config", "core.hooksPath"])
    if code != 0 or chemin != "hooks":
        return ("ERREUR", "Hooks Git non activés : les commits et pushs ne sont pas contrôlés",
                "Lancez : sh scripts/install_hooks.sh")
    manquants = [nom for nom in ("pre-commit", "pre-push", "post-commit")
                 if not os.access(RACINE / "hooks" / nom, os.X_OK)]
    if manquants:
        return ("ERREUR", "Hooks absents ou non exécutables : " + ", ".join(manquants),
                "Lancez : sh scripts/install_hooks.sh")
    return ("OK", "Hooks Git actifs (pre-commit, pre-push)", "")


def verifier_docker():
    code, sortie = executer(["docker", "--version"])
    if code != 0:
        return ("ATTENTION", "Docker introuvable (facultatif, utile pour la démonstration)",
                "Installez Docker Desktop et activez l'intégration WSL.")
    return ("OK", sortie.split(",")[0], "")


def main():
    print("SecureGate doctor : diagnostic de l'environnement\n")
    verifications = [verifier_python, verifier_git, verifier_venv, verifier_modules,
                     verifier_semgrep, verifier_hooks, verifier_docker]
    compteurs = {"OK": 0, "ATTENTION": 0, "ERREUR": 0}
    for verifier in verifications:
        niveau, texte, correctif = verifier()
        compteurs[niveau] += 1
        print("%-12s %s" % ("[" + niveau + "]", texte))
        if correctif:
            print("%-12s Correctif : %s" % ("", correctif))
    print("\nRésultat : %d OK, %d attention, %d erreur" % (
        compteurs["OK"], compteurs["ATTENTION"], compteurs["ERREUR"]))
    if compteurs["ERREUR"]:
        print("ENVIRONNEMENT INCOMPLET")
        return 2
    print("ENVIRONNEMENT PRÊT")
    return 0


if __name__ == "__main__":
    sys.exit(main())
