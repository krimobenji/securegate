#!/usr/bin/env python3
"""SecureGate : orchestrateur de la chaîne de contrôles (arrêt au premier échec)."""
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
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


CODE_SERVEUR = (
    "import sys\n"
    "from app.main import create_app\n"
    "create_app(sys.argv[1]).run(host='127.0.0.1', port=int(sys.argv[2]))\n"
)


def port_libre():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def smoke_test():
    """Démarre l'application sur un port libre et vérifie /health. Retourne (réussite, sortie)."""
    port = port_libre()
    url = "http://127.0.0.1:%d/health" % port
    with tempfile.TemporaryDirectory() as dossier:
        base = str(Path(dossier) / "smoke.db")
        serveur = subprocess.Popen([PY, "-c", CODE_SERVEUR, base, str(port)], cwd=RACINE,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            limite = time.monotonic() + 10
            while time.monotonic() < limite and serveur.poll() is None:
                try:
                    with urllib.request.urlopen(url, timeout=1) as reponse:
                        corps = json.loads(reponse.read().decode("utf-8"))
                    if corps.get("status") == "ok":
                        return True, "GET /health : 200 %s" % corps
                    return False, "Réponse inattendue de /health : %s" % corps
                except urllib.error.HTTPError as erreur:
                    return False, "GET /health : réponse HTTP %d au lieu de 200" % erreur.code
                except (urllib.error.URLError, OSError):
                    time.sleep(0.2)
            return False, "L'application n'a pas répondu sur /health (démarrage impossible)."
        finally:
            serveur.terminate()
            try:
                trace = serveur.communicate(timeout=5)[0]
            except subprocess.TimeoutExpired:
                serveur.kill()
                trace = serveur.communicate()[0]
            if trace and serveur.returncode not in (0, -15):
                print("    Sortie de l'application :\n" + extrait(trace.strip(), 15))


def etapes():
    semgrep = outil("semgrep")
    commande_semgrep = None
    if semgrep:
        commande_semgrep = [semgrep, "--config", "security/semgrep/rules.yml", "--metrics=off",
                            "--disable-version-check", "--error", "--quiet", "app"]
    return [
        {"num": 1, "nom": "Tests fonctionnels", "code": 10,
         "cmd": [PY, "-m", "pytest", "-q", "--cov=app", "--cov-fail-under=80"]},
        {"num": 2, "nom": "Démarrage de l'application", "code": 15, "fonction": smoke_test},
        {"num": 3, "nom": "Détection de secrets", "code": 20,
         "cmd": [PY, "security/secret_scan.py", "app"]},
        {"num": 4, "nom": "Analyse Bandit", "code": 30,
         "cmd": [PY, "-m", "bandit", "-r", "app", "-ll", "-q"]},
        {"num": 5, "nom": "Règles Semgrep", "code": 40, "cmd": commande_semgrep},
    ]


def executer(etape):
    """Retourne (réussite, sortie). réussite vaut None si l'outil est introuvable."""
    if "fonction" in etape:
        return etape["fonction"]()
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
