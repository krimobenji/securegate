#!/usr/bin/env python3
"""SecureGate : orchestrateur de la chaîne de contrôles (arrêt au premier échec)."""
import json
import os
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

try:
    from pipeline import journal, synchro
except ImportError:  # lancé comme script : le dossier pipeline/ est dans le chemin
    import journal
    import synchro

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


# --------------------------------------------------------------------------
# Traces : un dossier horodaté par exécution (rapports/AAAA-MM-JJ_HHMMSS/)
# --------------------------------------------------------------------------
import io
import xml.etree.ElementTree as ET
from datetime import datetime

DOSSIER_RAPPORTS = RACINE / "rapports"
DETAIL_MAX = 4000


class Tee:
    """Écrit en même temps à l'écran et dans une copie mémoire (pour console.log)."""

    def __init__(self, *flux):
        self.flux = flux

    def write(self, texte):
        for flux in self.flux:
            flux.write(texte)
        return len(texte)

    def flush(self):
        for flux in self.flux:
            flux.flush()


def creer_dossier(debut):
    base = debut.strftime("%Y-%m-%d_%H%M%S")
    dossier = DOSSIER_RAPPORTS / base
    suffixe = 1
    while dossier.exists():
        suffixe += 1
        dossier = DOSSIER_RAPPORTS / ("%s_%d" % (base, suffixe))
    dossier.mkdir(parents=True)
    return dossier


def ecrire_rapport(dossier, debut, bilan, code):
    rapport = {
        "projet": "SecureGate",
        "date": debut.isoformat(timespec="seconds"),
        "verdict": bilan["verdict"],
        "exit_code": code,
        "options": bilan["options"],
        "etapes_en_echec": bilan["echecs"],
        "etapes": [{**e, "detail": e["detail"][-DETAIL_MAX:]} for e in bilan["etapes"]],
    }
    (dossier / "report.json").write_text(
        json.dumps(rapport, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def ecrire_junit(dossier, bilan):
    etapes_ = bilan["etapes"]
    echecs = sum(1 for e in etapes_ if e["statut"] == "echec")
    erreurs = sum(1 for e in etapes_ if e["statut"] == "env")
    ignores = sum(1 for e in etapes_ if e["statut"] == "non_execute")
    suite = ET.Element("testsuite", name="SecureGate", tests=str(len(etapes_)),
                       failures=str(echecs), errors=str(erreurs), skipped=str(ignores))
    for e in etapes_:
        cas = ET.SubElement(suite, "testcase", classname="securegate",
                            name="%d-%s" % (e["num"], e["nom"]), time="%.2f" % e["duree_s"])
        if e["statut"] == "echec":
            ET.SubElement(cas, "failure", message="code %d" % e["code"]).text = e["detail"][-DETAIL_MAX:]
        elif e["statut"] == "env":
            ET.SubElement(cas, "error", message="environnement").text = e["detail"]
        elif e["statut"] == "non_execute":
            ET.SubElement(cas, "skipped")
    ET.ElementTree(suite).write(dossier / "junit.xml", encoding="utf-8", xml_declaration=True)


def ajouter_historique(dossier, debut, bilan, code):
    verdict = bilan["verdict"]
    if verdict == "BLOQUEE":
        resume = "BLOQUEE  " + " ; ".join(bilan["echecs"])
    elif verdict == "PARTIEL":
        resume = "PARTIEL  étapes " + ",".join(str(n) for n in bilan["options"]["stages"])
    else:
        resume = verdict
    ligne = "%s | code %-2d | %s | %s\n" % (debut.strftime("%Y-%m-%d %H:%M:%S"), code, resume,
                                            chemin_relatif(dossier))
    with open(DOSSIER_RAPPORTS / "historique.log", "a", encoding="utf-8") as fichier:
        fichier.write(ligne)


# --------------------------------------------------------------------------
# Options de la ligne de commande
# --------------------------------------------------------------------------
import argparse
import importlib.util

CODE_USAGE = 64
MODULES_REQUIS = {1: ["pytest", "pytest_cov"], 4: ["bandit"]}


class AnalyseurArguments(argparse.ArgumentParser):
    """Comme argparse, mais une mauvaise utilisation sort avec le code 64."""

    def error(self, message):
        self.print_usage(sys.stderr)
        sys.stderr.write("Erreur d'utilisation : %s\n" % message)
        sys.exit(CODE_USAGE)


def lire_selection(texte):
    """'1,3' ou '3-5' devient [1, 3] ou [3, 4, 5]. Lève ValueError si le texte est invalide."""
    if not texte:
        return list(range(1, NB_ETAPES + 1))
    numeros = set()
    try:
        for morceau in texte.split(","):
            if "-" in morceau:
                debut, fin = morceau.split("-", 1)
                numeros.update(range(int(debut), int(fin) + 1))
            else:
                numeros.add(int(morceau))
    except ValueError:
        raise ValueError("--stages attend des numéros, par exemple 1,3 ou 3-5 (reçu : %r)" % texte)
    if not numeros or min(numeros) < 1 or max(numeros) > NB_ETAPES:
        raise ValueError("--stages : les numéros d'étape vont de 1 à %d" % NB_ETAPES)
    return sorted(numeros)


def lire_arguments(argv):
    analyseur = AnalyseurArguments(prog="devsecops.py",
                                   description="SecureGate : chaîne de contrôles bloquante.")
    analyseur.add_argument("--keep-going", action="store_true",
                           help="continuer après un échec et lister tous les problèmes")
    analyseur.add_argument("--strict", action="store_true",
                           help="Bandit signale aussi les alertes de gravité faible")
    analyseur.add_argument("--stages", metavar="LISTE",
                           help="n'exécuter que ces étapes, par exemple 1,3 ou 3-5")
    analyseur.add_argument("--source", default=os.environ.get("SECUREGATE_SOURCE", "manuel"),
                           help="origine du contrôle : " + ", ".join(journal.SOURCES))
    args = analyseur.parse_args(argv)
    if args.source not in journal.SOURCES:
        analyseur.error("--source : valeurs possibles : " + ", ".join(journal.SOURCES))
    try:
        args.selection = lire_selection(args.stages)
    except ValueError as erreur:
        analyseur.error(str(erreur))
    return args


def appliquer_strict(liste):
    """Mode strict : Bandit passe de « gravité moyenne et plus » (-ll) à « toutes » (-l)."""
    for etape in liste:
        if etape["num"] == 4:
            etape["cmd"] = ["-l" if mot == "-ll" else mot for mot in etape["cmd"]]


def verifier_environnement(liste, selection):
    """Liste ce qui manque pour les étapes choisies (vide si tout est prêt)."""
    manques = []
    for etape in liste:
        if etape["num"] not in selection:
            continue
        for module in MODULES_REQUIS.get(etape["num"], []):
            if importlib.util.find_spec(module) is None:
                manques.append("module Python « %s » (étape %d)" % (module, etape["num"]))
        if "cmd" in etape and etape["cmd"] is None:
            manques.append("commande « semgrep » (étape %d)" % etape["num"])
    return manques


# --------------------------------------------------------------------------
# La chaîne complète
# --------------------------------------------------------------------------
def lancer_chaine(selection, keep_going=False, strict=False):
    """Exécute les étapes choisies dans l'ordre. Retourne (code, bilan)."""
    print("SecureGate : chaîne de contrôles\n")
    liste = etapes()
    if strict:
        appliquer_strict(liste)
    bilan = {
        "verdict": "AUTORISEE", "echecs": [],
        "options": {"keep_going": keep_going, "strict": strict, "stages": selection},
        "etapes": [{"num": e["num"], "nom": e["nom"], "statut": "non_execute", "code": 0,
                    "duree_s": 0.0, "constats": [], "detail": ""} for e in liste]}

    manques = verifier_environnement(liste, selection)
    if manques:
        bilan["verdict"] = "ENVIRONNEMENT"
        print("ENVIRONNEMENT INCOMPLET : aucune étape n'a été exécutée")
        for manque in manques:
            print("  Manquant       : %s" % manque)
        print("  Correctif      : lancez « make setup »")
        print("  Code de retour : 2")
        return 2, bilan

    codes = []
    for index, etape in enumerate(liste):
        if etape["num"] not in selection:
            continue
        debut = time.perf_counter()
        resultat = executer(etape)
        duree = time.perf_counter() - debut
        titre = ("[%d/%d] %s " % (etape["num"], NB_ETAPES, etape["nom"])).ljust(38, ".")
        enreg = bilan["etapes"][index]
        enreg.update(statut=resultat["statut"], duree_s=round(duree, 2),
                     constats=resultat["constats"], detail=resultat["detail"])
        if resultat["statut"] == "ok":
            print("%s OK (%.1f s)" % (titre, duree))
            continue
        code = 2 if resultat["statut"] == "env" else etape["code"]
        enreg["code"] = code
        codes.append(code)
        bilan["echecs"].append("%d/%d %s" % (etape["num"], NB_ETAPES, etape["nom"]))
        print("%s %s" % (titre, "ENVIRONNEMENT" if code == 2 else "ÉCHEC (code %d)" % code))
        afficher_constats(resultat)
        if not keep_going:
            break

    if not codes:
        if len(selection) == NB_ETAPES:
            print("\nLIVRAISON AUTORISÉE")
        else:
            bilan["verdict"] = "PARTIEL"
            print("\nCONTRÔLE PARTIEL RÉUSSI : étapes %s" % ", ".join(str(n) for n in selection))
            print("  La livraison n'est pas autorisée tant que les %d étapes n'ont pas toutes réussi."
                  % NB_ETAPES)
        return 0, bilan

    bilan["verdict"] = "BLOQUEE"
    code = codes[0]
    non_executees = ["%d (%s)" % (e["num"], e["nom"]) for e in bilan["etapes"]
                     if e["statut"] == "non_execute"]
    print("LIVRAISON BLOQUÉE")
    if keep_going:
        print("  Étapes en échec      : %s" % " ; ".join(bilan["echecs"]))
    else:
        print("  Étape bloquante      : %s" % bilan["echecs"][0])
    print("  Étapes non exécutées : %s" % (", ".join(non_executees) if non_executees else "aucune"))
    print("  Code de retour       : %d%s" % (code, " (premier échec)" if len(codes) > 1 else ""))
    return code, bilan


def main(argv=None):
    args = lire_arguments(sys.argv[1:] if argv is None else argv)
    debut = datetime.now()
    dossier = creer_dossier(debut)
    console = io.StringIO()
    ecran = sys.stdout
    sys.stdout = Tee(ecran, console)
    try:
        code, bilan = lancer_chaine(args.selection, args.keep_going, args.strict)
    finally:
        sys.stdout = ecran
    (dossier / "console.log").write_text(console.getvalue(), encoding="utf-8")
    ecrire_rapport(dossier, debut, bilan, code)
    ecrire_junit(dossier, bilan)
    ajouter_historique(dossier, debut, bilan, code)
    evenement = None
    try:
        evenement = journal.construire_evenement(args.source, RACINE, debut, code, bilan,
                                                 chemin_relatif(dossier))
        journal.enregistrer(DOSSIER_RAPPORTS / "securegate.db", evenement)
    except Exception as erreur:  # le journal ne doit jamais changer le verdict de la chaîne
        print("ATTENTION : événement non enregistré dans le journal (%s)" % erreur)
    try:  # envoi au serveur central : une panne réseau ne change jamais le verdict
        envoi = synchro.envoyer(DOSSIER_RAPPORTS / "securegate.db")
        if envoi["etat"] in ("injoignable", "refuse", "erreur"):
            print("Serveur central : %s" % envoi["message"])
    except Exception:  # noqa: BLE001
        pass
    if evenement is not None and os.environ.get("SECUREGATE_EMIT_EVENT") == "1":
        print(journal.MARQUEUR + json.dumps(evenement, ensure_ascii=False))
    print("Traces : %s/" % chemin_relatif(dossier))
    return code


if __name__ == "__main__":
    sys.exit(main())
