#!/usr/bin/env python3
"""SecureGate : orchestrateur de la chaîne de contrôles (arrêt au premier échec)."""
import json
import re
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
MAX_CONSTATS = 5

CORRECTIFS = {
    "B608": "Utiliser une requête paramétrée : mettre des « ? » dans la requête et passer les valeurs à part.",
    "B324": "Remplacer MD5 par PBKDF2 avec un sel (hashlib.pbkdf2_hmac).",
    "securegate-sql-concatenation": "Utiliser une requête paramétrée : mettre des « ? » dans la requête et passer les valeurs à part.",
    "securegate-sql-fstring": "Utiliser une requête paramétrée : mettre des « ? » dans la requête et passer les valeurs à part.",
}


# --------------------------------------------------------------------------
# Constats : une alerte = fichier, ligne, règle, description, correctif
# --------------------------------------------------------------------------
def constat(fichier, ligne, regle, description, correctif, gravite=""):
    return {"fichier": fichier, "ligne": ligne, "regle": regle,
            "description": description, "correctif": correctif, "gravite": gravite}


def chemin_relatif(chemin):
    try:
        return str(Path(chemin).resolve().relative_to(RACINE))
    except ValueError:
        return str(chemin)


def analyser_pytest(sortie, erreurs=""):
    constats = []
    for ligne in sortie.splitlines():
        m = re.match(r"FAILED (\S+?)::(\S+)(?: - (.*))?$", ligne)
        if m:
            constats.append(constat(m.group(1), None, m.group(2), m.group(3) or "test en échec",
                                    "Corriger le code testé (ou le test), puis relancer « make test »."))
        m = re.search(r"FAIL Required test coverage of (\d+)% not reached\. Total coverage: ([\d.]+)%", ligne)
        if m:
            constats.append(constat("app/", None, "couverture",
                                    "couverture de %s %% inférieure au seuil de %s %%" % (m.group(2), m.group(1)),
                                    "Ajouter des tests pour les lignes non couvertes (« make coverage »)."))
    return constats


def analyser_secrets(sortie, erreurs=""):
    constats = []
    for ligne in sortie.splitlines():
        m = re.match(r"\s*(.+?):(\d+)\s+règle : (\S+)(?:\s+\|\s+conseil : (.+))?$", ligne)
        if m:
            conseil = m.group(4) or "Sortir le secret du code : le lire depuis une variable d'environnement."
            constats.append(constat(m.group(1), int(m.group(2)), m.group(3),
                                    "secret écrit en clair dans le code", conseil))
    return constats


def analyser_bandit(sortie, erreurs=""):
    try:
        resultats = json.loads(sortie).get("results", [])
    except ValueError:
        return []
    return [constat(chemin_relatif(r["filename"]), r["line_number"], r["test_id"], r["issue_text"],
                    CORRECTIFS.get(r["test_id"], "Voir " + r["more_info"]), r["issue_severity"].capitalize())
            for r in resultats]


def analyser_semgrep(sortie, erreurs=""):
    try:
        resultats = json.loads(sortie).get("results", [])
    except ValueError:
        return []
    constats = []
    for r in resultats:
        regle = r["check_id"].split(".")[-1]
        message = " ".join(r["extra"]["message"].split())
        constats.append(constat(chemin_relatif(r["path"]), r["start"]["line"], regle, message,
                                CORRECTIFS.get(regle, message), "Erreur"))
    return constats


# --------------------------------------------------------------------------
# Étape 2 : démarrage réel de l'application
# --------------------------------------------------------------------------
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
    """Démarre l'application sur un port libre et vérifie /health. Retourne (réussite, texte)."""
    port = port_libre()
    url = "http://127.0.0.1:%d/health" % port
    resultat = (False, "L'application n'a pas répondu sur /health (démarrage impossible).")
    trace = ""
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
                        resultat = (True, "GET /health : 200 %s" % corps)
                    else:
                        resultat = (False, "Réponse inattendue de /health : %s" % corps)
                    break
                except urllib.error.HTTPError as erreur:
                    resultat = (False, "GET /health : réponse HTTP %d au lieu de 200" % erreur.code)
                    break
                except (urllib.error.URLError, OSError):
                    time.sleep(0.2)
        finally:
            serveur.terminate()
            try:
                trace = serveur.communicate(timeout=5)[0]
            except subprocess.TimeoutExpired:
                serveur.kill()
                trace = serveur.communicate()[0]
    if not resultat[0] and trace and serveur.returncode not in (0, -15):
        resultat = (False, resultat[1] + "\n" + extrait(trace.strip(), 8))
    return resultat


# --------------------------------------------------------------------------
# Les étapes de la chaîne
# --------------------------------------------------------------------------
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
                            "--disable-version-check", "--error", "--quiet", "--json", "app"]
    return [
        {"num": 1, "nom": "Tests fonctionnels", "code": 10, "analyse": analyser_pytest,
         "cmd": [PY, "-m", "pytest", "-q", "--cov=app", "--cov-fail-under=80"]},
        {"num": 2, "nom": "Démarrage de l'application", "code": 15, "fonction": smoke_test},
        {"num": 3, "nom": "Détection de secrets", "code": 20, "analyse": analyser_secrets,
         "cmd": [PY, "security/secret_scan.py", "app"]},
        {"num": 4, "nom": "Analyse Bandit", "code": 30, "analyse": analyser_bandit,
         "cmd": [PY, "-m", "bandit", "-r", "app", "-ll", "-q", "-f", "json"]},
        {"num": 5, "nom": "Règles Semgrep", "code": 40, "analyse": analyser_semgrep,
         "cmd": commande_semgrep},
    ]


def extrait(texte, maximum=25):
    lignes = texte.splitlines()[-maximum:]
    return "\n".join("    " + ligne for ligne in lignes)


def executer(etape):
    """Retourne {'statut': 'ok' | 'echec' | 'env', 'constats': [...], 'detail': texte}."""
    if "fonction" in etape:
        reussite, texte = etape["fonction"]()
        if reussite:
            return {"statut": "ok", "constats": [], "detail": texte}
        return {"statut": "echec", "detail": texte, "constats": [constat(
            "app/", None, "démarrage", texte.splitlines()[0],
            "Lancer « python3 -m app.main » et lire l'erreur affichée.")]}
    if etape["cmd"] is None:
        return {"statut": "env", "constats": [], "detail": "Outil introuvable : lancez « make setup »."}
    r = subprocess.run(etape["cmd"], capture_output=True, text=True, cwd=RACINE)
    if r.returncode == 0:
        return {"statut": "ok", "constats": [], "detail": ""}
    return {"statut": "echec", "constats": etape["analyse"](r.stdout, r.stderr),
            "detail": (r.stdout + r.stderr).strip()}


def afficher_constats(resultat):
    constats = resultat["constats"]
    if not constats:
        print("")
        print(extrait(resultat["detail"]))
        print("")
        return
    for c in constats[:MAX_CONSTATS]:
        lieu = c["fichier"] + (" (ligne %d)" % c["ligne"] if c["ligne"] else "")
        print("")
        print("      Fichier   : %s" % lieu)
        print("      Règle     : %s, %s" % (c["regle"], c["description"]))
        if c["gravite"]:
            print("      Gravité   : %s" % c["gravite"])
        print("      Correctif : %s" % c["correctif"])
    if len(constats) > MAX_CONSTATS:
        print("\n      … et %d autre(s) problème(s)." % (len(constats) - MAX_CONSTATS))
    print("")


def main():
    print("SecureGate : chaîne de contrôles\n")
    liste = etapes()
    for index, etape in enumerate(liste):
        debut = time.perf_counter()
        resultat = executer(etape)
        duree = time.perf_counter() - debut
        titre = ("[%d/%d] %s " % (etape["num"], NB_ETAPES, etape["nom"])).ljust(38, ".")
        if resultat["statut"] == "ok":
            print("%s OK (%.1f s)" % (titre, duree))
            continue
        code = 2 if resultat["statut"] == "env" else etape["code"]
        print("%s %s" % (titre, "ENVIRONNEMENT" if code == 2 else "ÉCHEC (code %d)" % code))
        afficher_constats(resultat)
        suivantes = ["%d (%s)" % (e["num"], e["nom"]) for e in liste[index + 1:]]
        print("LIVRAISON BLOQUÉE")
        print("  Étape bloquante      : %d/%d, %s" % (etape["num"], NB_ETAPES, etape["nom"]))
        print("  Étapes non exécutées : %s" % (", ".join(suivantes) if suivantes else "aucune"))
        print("  Code de retour       : %d" % code)
        return code
    print("\nLIVRAISON AUTORISÉE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
