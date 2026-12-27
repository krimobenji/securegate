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

RACINE = Path(__file__).resolve().parent.parent  # le moteur SecureGate (règles, scripts)
if str(RACINE) not in sys.path:
    sys.path.append(str(RACINE))  # permet « import security » même quand ce fichier est lancé comme script

try:
    from pipeline import journal, projet, synchro
except ImportError:  # lancé comme script : le dossier pipeline/ est dans le chemin
    import journal
    import projet
    import synchro
from security import dependances
from security import owasp as catalogue
from security.secret_scan import EXTENSIONS as EXTENSIONS_SECRETS
CIBLE = RACINE                                   # le projet contrôlé (par défaut : SecureGate lui-même)
CONFIG = None                                    # configuration du projet contrôlé (None = mode historique)
PY = sys.executable
NB_ETAPES = 5
SOURCES_SECUREGATE = ("app", "pipeline", "security", "dashboard", "scripts")  # SecureGate se contrôle en entier
COUVERTURE_SECUREGATE = 80
MODELES_ENV = re.compile(r"\.(example|exemple|sample|template|dist)$")
FICHIERS_SENSIBLES_MAX = 500
MAX_CONSTATS = 5
MAX_AVERTISSEMENTS = 5

CORRECTIFS = {
    "B608": "Utiliser une requête paramétrée : mettre des « ? » dans la requête et passer les valeurs à part.",
    "B324": "Remplacer MD5 par PBKDF2 avec un sel (hashlib.pbkdf2_hmac).",
    "securegate-sql-concatenation": "Utiliser une requête paramétrée : mettre des « ? » dans la requête et passer les valeurs à part.",
    "securegate-sql-fstring": "Utiliser une requête paramétrée : mettre des « ? » dans la requête et passer les valeurs à part.",
}


# --------------------------------------------------------------------------
# Constats : une alerte = fichier, ligne, règle, description, correctif
# --------------------------------------------------------------------------
def constat(fichier, ligne, regle, description, correctif, gravite="", owasp=""):
    return {"fichier": fichier, "ligne": ligne, "regle": regle,
            "description": description, "correctif": correctif, "gravite": gravite,
            "owasp": owasp or catalogue.categorie_de(regle)}


def chemin_relatif(chemin):
    for base in (CIBLE, RACINE):
        try:
            return str(Path(chemin).resolve().relative_to(base))
        except ValueError:
            continue
    return str(chemin)


def sources_controlees():
    """Dossiers analysés : ceux de securegate.json, ou tout le code de SecureGate quand il se contrôle lui-même."""
    return list(CONFIG["sources"]) if CONFIG else list(SOURCES_SECUREGATE)


def fichiers_sensibles():
    """Fichiers suivis par Git, hors des sources, où un secret est souvent oublié : racine du projet et fichiers .env.

    Seuls les fichiers suivis comptent : un .env gardé sur le poste et ignoré par Git est la bonne pratique.
    Les modèles sans valeur réelle (.env.example, .env.sample...) ne sont pas ajoutés.
    """
    if "." in sources_controlees():
        return []  # tout le projet est déjà analysé
    retenus = []
    for nom in (journal.git_sortie(CIBLE, "ls-files", "-z") or "").split("\0"):
        chemin = Path(nom)
        if not nom or not (CIBLE / nom).is_file():
            continue
        est_env = chemin.name.startswith(".env") and not MODELES_ENV.search(chemin.name)
        a_la_racine = len(chemin.parts) == 1 and chemin.suffix in EXTENSIONS_SECRETS and not chemin.name.startswith(".env")
        if est_env or a_la_racine:
            retenus.append(nom)
    return retenus[:FICHIERS_SENSIBLES_MAX]


def source_principale():
    return sources_controlees()[0].rstrip("/") + "/"


def analyser_pytest(sortie, erreurs=""):
    constats = []
    for ligne in sortie.splitlines():
        m = re.match(r"FAILED (\S+?)::(\S+)(?: - (.*))?$", ligne)
        if m:
            constats.append(constat(m.group(1), None, m.group(2), m.group(3) or "test en échec",
                                    "Corriger le code testé (ou le test), puis relancer « make test »."))
        m = re.search(r"FAIL Required test coverage of (\d+)% not reached\. Total coverage: ([\d.]+)%", ligne)
        if m:
            constats.append(constat(source_principale(), None, "couverture",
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


GRAVITES_SEMGREP = {"ERROR": "Haute", "WARNING": "Moyenne", "INFO": "Faible"}


def analyser_semgrep(sortie, erreurs=""):
    try:
        resultats = json.loads(sortie).get("results", [])
    except ValueError:
        return []
    constats = []
    for r in resultats:
        regle = r["check_id"].split(".")[-1]
        message = " ".join(r["extra"]["message"].split())
        gravite = GRAVITES_SEMGREP.get(r["extra"].get("severity", "ERROR"), "Haute")
        constats.append(constat(chemin_relatif(r["path"]), r["start"]["line"], regle, message,
                                CORRECTIFS.get(regle, message), gravite,
                                catalogue.categorie_de(regle, r["extra"].get("metadata"))))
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
    chemin = CONFIG["demarrage"]["chemin"] if CONFIG else "/health"
    delai = CONFIG["demarrage"]["delai_s"] if CONFIG else 10
    url = "http://127.0.0.1:%d%s" % (port, chemin)
    resultat = (False, "L'application n'a pas répondu sur %s (démarrage impossible)." % chemin)
    trace = ""
    with tempfile.TemporaryDirectory() as dossier:
        base = str(Path(dossier) / "smoke.db")
        if CONFIG:
            lancement = projet.commande(CONFIG["demarrage"]["commande"], projet.python_de_la_cible(CIBLE, PY), port)
            environnement = dict(os.environ, PORT=str(port))
        else:
            lancement = [PY, "-c", CODE_SERVEUR, base, str(port)]
            environnement = None
        try:
            serveur = subprocess.Popen(lancement, cwd=CIBLE, env=environnement,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        except OSError as erreur:
            return (False, "Commande de démarrage impossible à lancer : %s" % erreur)
        try:
            limite = time.monotonic() + delai
            while time.monotonic() < limite and serveur.poll() is None:
                try:
                    with urllib.request.urlopen(url, timeout=1) as reponse:  # nosec B310  # http://127.0.0.1 uniquement
                        corps = reponse.read().decode("utf-8", "replace")
                    if CONFIG:
                        resultat = (True, "GET %s : %d" % (chemin, reponse.status))
                    elif json.loads(corps).get("status") == "ok":
                        resultat = (True, "GET /health : 200 %s" % json.loads(corps))
                    else:
                        resultat = (False, "Réponse inattendue de /health : %s" % corps)
                    break
                except urllib.error.HTTPError as erreur:
                    resultat = (False, "GET %s : réponse HTTP %d au lieu de 200" % (chemin, erreur.code))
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
    sources = sources_controlees()
    commande_semgrep = None
    if semgrep:
        commande_semgrep = [semgrep, "--config", str(RACINE / "security" / "semgrep"), "--metrics=off",
                            "--disable-version-check", "--quiet", "--json", *sources]
    if CONFIG is None:  # SecureGate se contrôle lui-même (application cible et outil)
        tests = {"cmd": [PY, "-m", "pytest", "-q", *("--cov=" + s for s in sources),
                         "--cov-fail-under=%d" % COUVERTURE_SECUREGATE], "non_applicable": None}
        demarrage = {"non_applicable": None}
    else:
        tests = commande_des_tests()
        demarrage = {"non_applicable": None if CONFIG["demarrage"] else
                     "aucune commande de démarrage configurée (clé « demarrage » de securegate.json)"}
    return [
        {"num": 1, "nom": "Tests fonctionnels", "code": 10, "analyse": analyser_pytest, **tests},
        {"num": 2, "nom": "Démarrage de l'application", "code": 15, "fonction": smoke_test, **demarrage},
        {"num": 3, "nom": "Détection de secrets", "code": 20, "analyse": analyser_secrets,
         "cmd": [PY, str(RACINE / "security" / "secret_scan.py"), *sources, *fichiers_sensibles()]},
        {"num": 4, "nom": "Analyse Bandit", "code": 30, "analyse": analyser_bandit,
         "cmd": [PY, "-m", "bandit", "-r", *sources, "-ll", "-q", "-f", "json"]},
        {"num": 5, "nom": "Règles Semgrep", "code": 40, "analyse": analyser_semgrep,
         "cmd": commande_semgrep, "owasp": True},
    ]


def commande_des_tests():
    """Étape 1 d'un projet contrôlé : la commande de tests de securegate.json, avec l'interpréteur du projet."""
    if not CONFIG["tests"]:
        return {"cmd": None, "non_applicable": "aucun test configuré (clé « tests » de securegate.json) : étape non vérifiée"}
    python = projet.python_de_la_cible(CIBLE, PY)
    cmd = projet.commande(CONFIG["tests"]["commande"], python)
    seuil = CONFIG["tests"]["couverture_min"]
    if seuil:
        cmd += ["--cov=" + source for source in CONFIG["sources"]] + ["--cov-fail-under=%d" % seuil]
    return {"cmd": cmd, "non_applicable": None}


def extrait(texte, maximum=25):
    lignes = texte.splitlines()[-maximum:]
    return "\n".join("    " + ligne for ligne in lignes)


def executer(etape):
    """Retourne {'statut': 'ok' | 'echec' | 'env', 'constats': [...], 'detail': texte}."""
    if etape.get("non_applicable"):
        return {"statut": "ok", "constats": [], "detail": etape["non_applicable"], "non_applicable": True}
    if "fonction" in etape:
        reussite, texte = etape["fonction"]()
        if reussite:
            return {"statut": "ok", "constats": [], "detail": texte}
        return {"statut": "echec", "detail": texte, "constats": [constat(
            source_principale(), None, "démarrage", texte.splitlines()[0],
            "Lancer la commande de démarrage du projet à la main et lire l'erreur affichée.")]}
    if etape["cmd"] is None:
        return {"statut": "env", "constats": [], "detail": "Outil introuvable : lancez « make setup »."}
    r = subprocess.run(etape["cmd"], capture_output=True, text=True, cwd=CIBLE)
    if etape.get("owasp"):
        return resultat_owasp(r)
    if r.returncode == 0:
        return {"statut": "ok", "constats": [], "detail": ""}
    return {"statut": "echec", "constats": etape["analyse"](r.stdout, r.stderr),
            "detail": (r.stdout + r.stderr).strip()}


def reglages_owasp():
    """(niveau qui bloque, règles ignorées) : lus dans securegate.json, valeurs prudentes sinon."""
    if CONFIG and CONFIG.get("owasp"):
        return CONFIG["owasp"]["niveau"], set(CONFIG["owasp"]["ignorer"])
    return projet.NIVEAU_OWASP_DEFAUT, set()


def separer_par_gravite(constats):
    """(bloquants, avertissements) : « haute » bloque toujours ; « moyenne » bloque si le niveau est « moyenne »."""
    niveau, ignorees = reglages_owasp()
    gardes = [c for c in constats if c["regle"] not in ignorees]
    bloque = ("Haute", "Moyenne") if niveau == "moyenne" else ("Haute",)
    return ([c for c in gardes if c["gravite"] in bloque], [c for c in gardes if c["gravite"] not in bloque])


def resultat_owasp(r):
    """Étape 5 : règles Semgrep (dont les règles OWASP) puis contrôles des dépendances et du modèle de menaces."""
    try:
        donnees = json.loads(r.stdout)
    except ValueError:
        donnees = None
    if r.returncode not in (0, 1) or donnees is None:
        texte = (r.stderr or r.stdout).strip() or "Semgrep s'est arrêté sans message"
        return {"statut": "echec", "detail": texte, "avertissements": [], "constats": [constat(
            "security/semgrep", None, "semgrep-erreur", "Semgrep n'a pas pu appliquer les règles : " + extrait(texte, 3).strip(),
            "Corriger le fichier de règles indiqué (« semgrep --validate --config security/semgrep »).", "Haute")]}
    bloquants, avertissements = separer_par_gravite(analyser_semgrep(r.stdout) + dependances.controler(CIBLE))
    resume = "%d alerte(s) bloquante(s), %d avertissement(s)" % (len(bloquants), len(avertissements))
    return {"statut": "echec" if bloquants else "ok", "constats": bloquants, "avertissements": avertissements,
            "detail": resume if bloquants else ""}


def afficher_avertissements(resultat):
    avertissements = resultat.get("avertissements") or []
    for c in avertissements[:MAX_AVERTISSEMENTS]:
        lieu = c["fichier"] + (" (ligne %d)" % c["ligne"] if c["ligne"] else "")
        print("      Avertissement : %s, règle %s" % (lieu, c["regle"]))
        if c.get("owasp"):
            print("        OWASP     : %s" % catalogue.libelle(c["owasp"]))
        print("        Correctif : %s" % c["correctif"])
    if len(avertissements) > MAX_AVERTISSEMENTS:
        print("      … et %d autre(s) avertissement(s)." % (len(avertissements) - MAX_AVERTISSEMENTS))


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
        if c.get("owasp"):
            print("      OWASP     : %s" % catalogue.libelle(c["owasp"]))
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

DOSSIER_RAPPORTS = journal.DOSSIER_RAPPORTS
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
        "projet": CIBLE.name if CONFIG else "SecureGate",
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
    analyseur.add_argument("--cible", metavar="DOSSIER", default=os.environ.get("SECUREGATE_CIBLE"),
                           help="projet à contrôler (par défaut : SecureGate lui-même)")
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
        for module in ([] if CONFIG and etape["num"] == 1 else MODULES_REQUIS.get(etape["num"], [])):
            if importlib.util.find_spec(module) is None:
                manques.append("module Python « %s » (étape %d)" % (module, etape["num"]))
        if etape["num"] == 1 and CONFIG and etape.get("cmd"):
            python = etape["cmd"][0]
            modules = ["pytest"] + (["pytest_cov"] if CONFIG["tests"]["couverture_min"] else [])
            for module in modules:
                if subprocess.run([python, "-c", "import " + module], capture_output=True, cwd=CIBLE).returncode != 0:
                    manques.append("module Python « %s » dans l'environnement du projet (étape 1) : pip install %s"
                                   % (module, module.replace("_", "-")))
        if "cmd" in etape and etape["cmd"] is None and not etape.get("non_applicable"):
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
                     constats=resultat["constats"], detail=resultat["detail"],
                     avertissements=resultat.get("avertissements", []))
        if resultat["statut"] == "ok":
            if resultat.get("non_applicable"):
                enreg["non_applicable"] = True
                print("%s NON APPLICABLE" % titre)
                print("      %s" % resultat["detail"])
            else:
                print("%s OK (%.1f s)" % (titre, duree))
            afficher_avertissements(resultat)
            continue
        code = 2 if resultat["statut"] == "env" else etape["code"]
        enreg["code"] = code
        codes.append(code)
        bilan["echecs"].append("%d/%d %s" % (etape["num"], NB_ETAPES, etape["nom"]))
        print("%s %s" % (titre, "ENVIRONNEMENT" if code == 2 else "ÉCHEC (code %d)" % code))
        afficher_constats(resultat)
        afficher_avertissements(resultat)
        if not keep_going:
            break

    if not codes:
        ignorees = [str(e["num"]) for e in bilan["etapes"] if e.get("non_applicable")]
        nb_avertissements = sum(len(e.get("avertissements") or []) for e in bilan["etapes"])
        if len(selection) == NB_ETAPES:
            print("\nLIVRAISON AUTORISÉE")
            if ignorees:
                print("  Attention : étape(s) %s non applicable(s), donc non vérifiée(s)." % ", ".join(ignorees))
            if nb_avertissements:
                print("  %d avertissement(s) OWASP : ils n'empêchent pas la livraison, mais sont à traiter." % nb_avertissements)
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


def configurer_cible(chemin):
    """Pointe la chaîne vers un autre projet. Retourne un message d'erreur, ou None si tout va bien."""
    global CIBLE, CONFIG, DOSSIER_RAPPORTS
    dossier = Path(chemin).expanduser().resolve()
    if not dossier.is_dir():
        return "le dossier %s n'existe pas" % chemin
    try:
        config, _ = projet.charger(dossier)
    except projet.ConfigInvalide as erreur:
        return "%s : %s" % (projet.NOM_FICHIER, erreur)
    os.chdir(dossier)
    CIBLE, CONFIG = dossier, config
    DOSSIER_RAPPORTS = DOSSIER_RAPPORTS / "projets" / config["nom"]
    return None


def main(argv=None):
    args = lire_arguments(sys.argv[1:] if argv is None else argv)
    debut = datetime.now()
    base_journal = DOSSIER_RAPPORTS / "securegate.db"  # un seul journal par poste, tous projets confondus
    if args.cible:
        erreur = configurer_cible(args.cible)
        if erreur:
            print("Erreur : %s" % erreur)
            return CODE_USAGE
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
        evenement = journal.construire_evenement(args.source, CIBLE, debut, code, bilan,
                                                 chemin_relatif(dossier), CONFIG["nom"] if CONFIG else None)
        journal.enregistrer(base_journal, evenement)
    except Exception as erreur:  # le journal ne doit jamais changer le verdict de la chaîne
        print("ATTENTION : événement non enregistré dans le journal (%s)" % erreur)
    # nosemgrep: securegate-owasp-a10-erreur-avalee (voulu : le réseau ne doit jamais changer le verdict)
    try:  # envoi au serveur central : une panne réseau ne change jamais le verdict
        envoi = synchro.envoyer(base_journal)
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
