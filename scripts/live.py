#!/usr/bin/env python3
"""Démo en direct : un chef de projet, des développeurs, de vrais commits et de vrais pushs, un tableau de bord vide au départ.

  python3 scripts/live.py demarrer [--recommencer]    terminal 1 : serveur Git de l'équipe + tableau de bord + fil en direct
  python3 scripts/live.py poste NOM --chef            terminal 2 : le poste du chef de projet
  python3 scripts/live.py poste NOM                   terminaux suivants : un poste par développeur

Rien n'est inventé : une ligne n'apparaît que si quelqu'un a réellement lancé un commit ou un push.
Le serveur Git contrôle chaque push reçu (hook pre-receive) : « --no-verify » ne permet donc pas de le contourner.
"""
import argparse
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unicodedata
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
if str(RACINE) not in sys.path:
    sys.path.insert(0, str(RACINE))

from dashboard import app as tableau, central  # noqa: E402
from scripts import simulation  # noqa: E402

DOSSIER = Path(os.environ.get("SECUREGATE_LIVE") or Path.home() / "securegate-live").expanduser().resolve()
MARQUEUR = ".live-securegate"
PORT_DEFAUT = 8090
SERVEUR_GIT = "Serveur Git"
PROJET = "suivi-colis"
ZERO = "0" * 40
COULEURS = {"ok": "\033[1;32m", "ko": "\033[1;31m", "warn": "\033[1;33m"}
FIN = "\033[0m"


class Refus(Exception):
    """Message clair pour l'utilisateur : rien n'a été fait."""


def depot():
    return DOSSIER / "serveur-git" / (PROJET + ".git")


def base():
    return DOSSIER / "serveur-central" / "central.db"


def identifiant(nom):
    """« Salma El Fassi » -> « salma-el-fassi » : sert au dossier du poste et aux noms de branches."""
    ascii_seul = unicodedata.normalize("NFKD", nom).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", ascii_seul.lower()).strip("-")


def git(dossier, *args, verifier=True):
    r = subprocess.run(["git", *args], cwd=dossier, env=simulation.environnement_neutre(), capture_output=True, text=True)
    if verifier and r.returncode != 0:
        raise Refus("git %s : %s" % (" ".join(args), (r.stderr or r.stdout).strip()))
    return r.stdout.strip() if r.returncode == 0 else ""


def ecrire_prive(fichier, donnees):
    descripteur = os.open(str(fichier), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descripteur, "w", encoding="utf-8") as sortie:
        json.dump(donnees, sortie, ensure_ascii=False)


def environnement(poste, **autres):
    propre = {c: v for c, v in simulation.environnement_neutre().items() if not c.startswith("MAKE") and c != "MFLAGS"}
    chemins = [str(RACINE / "bin"), str(Path(sys.executable).parent), propre.get("PATH", "")]
    return dict(propre, PATH=os.pathsep.join(chemins), SECUREGATE_CONFIG=str(poste / "client.json"),
                SECUREGATE_RAPPORTS=str(poste / "rapports"), SECUREGATE_LIVE=str(DOSSIER), **autres)


def donner_jeton(poste, nom, port):
    poste.mkdir(parents=True, exist_ok=True)
    ecrire_prive(poste / "client.json", {"url": "http://127.0.0.1:%d" % port, "token": central.creer_jeton(base(), nom)})


# --------------------------------------------------------------------------
# Terminal 1 : serveur Git, tableau de bord, fil en direct
# --------------------------------------------------------------------------
def creer_dossier(port):
    DOSSIER.mkdir(parents=True)
    (DOSSIER / MARQUEUR).write_text("Dossier créé par scripts/live.py : il peut être supprimé sans risque.\n", encoding="utf-8")
    depot().parent.mkdir()
    git(DOSSIER, "init", "-q", "--bare", "-b", "main", str(depot()))
    hook = depot() / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\n# Contrôle de chaque push reçu par le serveur : aucune option du poste ne peut l'éviter.\n"
                    "SECUREGATE_LIVE=%s exec %s %s recevoir\n" % tuple(shlex.quote(str(v)) for v in (
                        DOSSIER, sys.executable, RACINE / "scripts" / "live.py")), encoding="utf-8")
    hook.chmod(0o755)
    base().parent.mkdir()
    donner_jeton(DOSSIER / "serveur-git" / "poste", SERVEUR_GIT, port)


def ligne_du_fil(e):
    qui = e["auteur"] or e["emetteur"]
    return "%s  %s%-26s%s %-10s %-10s %s" % (e["date"][-8:], COULEURS[e["classe"]], e["verdict"], FIN, e["origine"], qui,
                                            e["probleme"] or e["message"] or e["branche"])


def suivre(serveur, tours=None):
    """Affiche chaque contrôle dès qu'il arrive. `tours` borne la boucle (tests)."""
    filtres = {"origine": "", "verdict": "", "projet": "", "n": tableau.LIMITE_MAX}
    dernier = max([e["id"] for e in tableau.evenements(base(), filtres)] or [0])
    while serveur.poll() is None and tours != 0:
        for e in reversed(tableau.evenements(base(), filtres)):
            if e["id"] > dernier:
                print(ligne_du_fil(e), flush=True)
                dernier = e["id"]
        time.sleep(1)
        tours = None if tours is None else tours - 1


def commande_demarrer(args):
    if simulation.port_occupe(args.port):
        raise Refus("le port %d est déjà utilisé : arrêtez l'autre serveur avec Ctrl+C, ou choisissez un autre port "
                    "(make live ARGS=\"--port 8091 --recommencer\")." % args.port)
    if DOSSIER.exists():
        if not (DOSSIER / MARQUEUR).is_file():
            raise Refus("%s existe déjà et n'a pas été créé par la démo : je n'y touche pas." % DOSSIER)
        if (DOSSIER / "reglages.json").is_file() and simulation.port_occupe(reglages()["port"]):
            raise Refus("la démo tourne déjà sur le port %d : arrêtez-la d'abord avec Ctrl+C." % reglages()["port"])
        if args.recommencer:
            shutil.rmtree(DOSSIER)
    nouveau = not DOSSIER.exists()
    if nouveau:
        creer_dossier(args.port)
        ecrire_prive(DOSSIER / "reglages.json", {"port": args.port})
    elif reglages()["port"] != args.port:
        raise Refus("cette démo a été créée sur le port %d : utilisez --port %d, ou --recommencer." % ((reglages()["port"],) * 2))
    mot_de_passe = os.environ.get("SECUREGATE_MOT_DE_PASSE") or secrets.token_urlsafe(6)
    gerer = simulation.Simulation(DOSSIER, args.port, False)  # réutilise le démarrage et l'arrêt du serveur
    gerer.base, gerer.mot_de_passe = base(), mot_de_passe
    for nom in (signal.SIGTERM, signal.SIGHUP):  # terminal fermé : « finally » arrête quand même le serveur
        signal.signal(nom, signal.default_int_handler)
    try:
        gerer.demarrer_serveur()
        print("\nTableau de bord : http://127.0.0.1:%d    utilisateur : chef    mot de passe : %s" % (args.port, mot_de_passe))
        print("%s\n" % ("Il est vide : il se remplira avec vos commits et vos pushs." if nouveau
                        else "Démo reprise avec ses contrôles déjà enregistrés. Pour repartir de zéro : make live ARGS=--recommencer"))
        print("Dans d'autres terminaux :  make chef     puis     make dev NOM=Omar     make dev NOM=Salma\n")
        print("--- Contrôles en direct (Ctrl+C pour tout arrêter) ---", flush=True)
        suivre(gerer.serveur)
        raise Refus("le serveur s'est arrêté : voir %s" % (base().parent / "serveur.log"))
    except (KeyboardInterrupt, EOFError):
        print("\nServeur arrêté. « make live » reprend la démo où elle en est.")
        return 0
    except simulation.Echec as erreur:
        raise Refus(str(erreur)) from erreur
    finally:
        gerer.arreter()


def reglages():
    try:
        return json.loads((DOSSIER / "reglages.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as erreur:
        raise Refus("aucune démo en cours : lancez d'abord « make live » dans un autre terminal.") from erreur


# --------------------------------------------------------------------------
# Le serveur Git contrôle chaque push (appelé par le hook pre-receive)
# --------------------------------------------------------------------------
def copie_neuve(temporaire, commit, branche):
    """Extrait le commit reçu, encore en quarantaine : Git ne l'a pas accepté dans le dépôt."""
    copie = Path(temporaire) / PROJET
    git(temporaire, "init", "-q", str(copie))
    objets = [str(depot() / "objects")] + [os.path.abspath(o) for o in (os.environ.get("GIT_QUARANTINE_PATH"),) if o]
    (copie / ".git" / "objects" / "info" / "alternates").write_text("\n".join(objets) + "\n", encoding="utf-8")
    git(copie, "update-ref", "refs/heads/" + branche, commit)
    git(copie, "symbolic-ref", "HEAD", "refs/heads/" + branche)
    git(copie, "reset", "-q", "--hard")
    git(copie, "config", "user.name", git(copie, "log", "-1", "--format=%an"))
    return copie


def controler(commit, branche, *options, silencieux=False):
    with tempfile.TemporaryDirectory(prefix="serveur-git-") as temporaire:
        copie = copie_neuve(temporaire, commit, branche)
        poste = Path(temporaire) / "essai" if silencieux else DOSSIER / "serveur-git" / "poste"
        return subprocess.run([sys.executable, str(RACINE / "pipeline" / "devsecops.py"), "--cible", str(copie), "--source", "serveur", *options],
                              env=environnement(poste), stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL if silencieux else None).returncode


def commits_intermediaires(commit):
    """Commits nouveaux du push, sauf le dernier : un secret effacé ensuite resterait lisible dans l'historique."""
    r = subprocess.run(["git", "rev-list", commit, "--not", "--all"], capture_output=True, text=True, check=True)
    return [c for c in r.stdout.split() if c != commit]


def commande_recevoir(_args):
    for ligne in sys.stdin.read().splitlines():
        _ancien, nouveau, reference = ligne.split(" ", 2)
        branche = reference.split("/", 2)[-1]
        if nouveau == ZERO:
            if branche == "main":
                print("Serveur Git : la branche main ne peut pas être supprimée.")
                return 1
            continue
        print("Serveur Git : contrôle de « %s » avant de l'accepter" % branche, flush=True)
        for commit in commits_intermediaires(nouveau):
            if controler(commit, branche, "--stages", "3", silencieux=True) != 0:
                controler(commit, branche, "--stages", "3")
                print("PUSH REFUSÉ : le commit %s de l'historique contient un secret, même s'il a été effacé ensuite." % commit[:7])
                print("Refaites un seul commit propre : git reset --soft origin/main, puis git commit.")
                return 1
        if controler(nouveau, branche) != 0:
            print("PUSH REFUSÉ par le serveur : « %s » n'a pas changé sur le dépôt de l'équipe." % branche)
            return 1
    return 0


# --------------------------------------------------------------------------
# Les postes : un vrai terminal, un vrai clone, de vrais hooks
# --------------------------------------------------------------------------
def preparer_projet_du_chef(projet):
    simulation.copier_projet(projet)
    git(projet, "init", "-q", "-b", "main")
    git(projet, "remote", "add", "origin", str(depot()))


def preparer_poste(nom, chef):
    """Retourne le dossier du projet sur ce poste, prêt à travailler. Rouvrir un poste existant ne change rien."""
    port = reglages()["port"]
    if not simulation.port_occupe(port):
        raise Refus("le serveur est arrêté : lancez « make live » dans un autre terminal.")
    cle = identifiant(nom)
    if not cle or len(nom) > 30:
        raise Refus("donnez un prénom (30 caractères au plus), par exemple : make dev NOM=Omar")
    poste = DOSSIER / "postes" / ("chef" if chef else cle)
    projet = poste / PROJET
    if projet.is_dir():
        return projet
    if not chef and not git(depot(), "rev-parse", "-q", "--verify", "refs/heads/main", verifier=False):
        raise Refus("le projet n'est pas encore sur le serveur : le chef doit d'abord faire son commit puis « git push ».")
    try:
        donner_jeton(poste, "%s (chef de projet)" % nom if chef else nom, port)
        if chef:
            preparer_projet_du_chef(projet)
        else:
            git(DOSSIER, "clone", "-q", str(depot()), str(projet))
        git(projet, "config", "user.name", nom)
        git(projet, "config", "user.email", "%s@%s.example" % (cle, PROJET))
        git(projet, "config", "push.default", "current")
        r = subprocess.run([str(RACINE / "bin" / "securegate"), "init", *(("--nom", PROJET) if chef else ())], cwd=projet,
                           env=environnement(poste), capture_output=True, text=True)
        if r.returncode != 0:
            raise Refus("« securegate init » a échoué :\n" + r.stdout + r.stderr)
        if chef:
            simulation.regler(projet)
    except (Refus, OSError, ValueError):
        shutil.rmtree(poste, ignore_errors=True)  # pas de poste à moitié prêt
        raise
    return projet


AIDE_CHEF = """Vous êtes le chef de projet. SecureGate est déjà branché sur le projet (securegate init).
  Première fois :   git add -A && git commit -m "Projet suivi-colis"   puis   git push
  Ensuite       :   fusionner              liste les branches acceptées par le serveur
                    fusionner BRANCHE      la fait entrer dans main"""
AIDE_DEV = """Vous êtes développeur. Travaillez normalement : nano, git add -A, git commit -m "...", git push
  taches            les tâches prêtes à jouer, avec la faute qu'elles contiennent
  tache NOM         crée votre branche et écrit le code de la tâche (avec sa faute)
  corriger NOM      écrit la version corrigée"""


def fichier_de_demarrage(poste, nom, chef):
    outil = "%s %s" % (shlex.quote(sys.executable), shlex.quote(str(RACINE / "scripts" / "live.py")))
    commandes = ("fusionner",) if chef else ("taches", "tache", "corriger")
    lignes = ["PS1=%s" % shlex.quote("\\[\\033[1;%sm\\][%s]\\[\\033[0m\\] \\W $ " % ("35" if chef else "36", nom + (" · chef" if chef else ""))),
              "alias ls='ls --color=auto'", "PROMPT_COMMAND="]
    lignes += ['%s() { %s %s "$@"; }' % (c, outil, c) for c in commandes]
    lignes += ["aide() { printf '%%s\\n' %s; }" % shlex.quote(AIDE_CHEF if chef else AIDE_DEV), "clear", "aide", "echo"]
    fichier = poste / "terminal.sh"
    fichier.write_text("\n".join(lignes) + "\n", encoding="utf-8")
    return fichier


def commande_poste(args):
    nom = " ".join((args.nom or "").split())
    if args.chef and not nom:
        nom = git(RACINE, "config", "user.name", verifier=False)[:30] or "Chef"
    if not re.fullmatch(r"[\w .'-]+", nom):
        raise Refus("donnez un prénom simple, par exemple : make dev NOM=Omar")
    projet = preparer_poste(nom, args.chef)
    nom = git(projet, "config", "user.name")
    demarrage = fichier_de_demarrage(projet.parent, nom, args.chef)
    subprocess.run(["bash", "--noprofile", "--rcfile", str(demarrage), "-i"], cwd=projet,
                   env=environnement(projet.parent, SECUREGATE_POSTE=identifiant(nom)))
    return 0


# --------------------------------------------------------------------------
# Raccourcis tapés dans les postes : ils montrent chaque commande Git lancée
# --------------------------------------------------------------------------
def montrer(*commande):
    print("$ " + " ".join(shlex.quote(m) for m in commande), flush=True)
    if subprocess.run(commande).returncode != 0:
        raise Refus("la commande ci-dessus a échoué : rien d'autre n'a été lancé.")


def exiger_projet():
    if not Path("securegate.json").is_file() or DOSSIER not in Path.cwd().resolve().parents:
        raise Refus("placez-vous dans le dossier du projet (%s) d'un poste de la démo." % PROJET)


def exiger_propre():
    if git(Path.cwd(), "status", "--porcelain"):
        raise Refus("vous avez du travail non commité (git status) : terminez-le d'abord.")


def commande_taches(_args):
    ou = {None: "aucune faute", "commit": "refusée au commit", "push": "refusée au push", "serveur": "à jouer avec --no-verify : refusée par le serveur"}
    for nom, scene in simulation.SCENES.items():
        print("  %-14s %-42s %s%s" % (nom, scene["titre"], ou[scene["etape"]], ", code %d" % scene["code"] if scene["code"] else ""))
    return 0


def commande_tache(args):
    exiger_projet()
    exiger_propre()
    scene = simulation.SCENES[args.scene]
    branche = "%s/%s" % (os.environ.get("SECUREGATE_POSTE") or "dev", args.scene)
    if git(Path.cwd(), "rev-parse", "-q", "--verify", "refs/heads/" + branche, verifier=False):
        raise Refus("la branche %s existe déjà sur ce poste : git switch %s" % (branche, branche))
    montrer("git", "switch", "-q", "main")
    montrer("git", "pull", "-q", "--ff-only", "origin", "main")
    montrer("git", "switch", "-q", "-c", branche)
    ecrits = simulation.ecrire_scene(args.scene, "faute" if scene["etape"] else "correction", Path.cwd())
    contourner = " --no-verify" if scene["etape"] == "serveur" else ""
    print("\nCode écrit : %s\nÀ vous :\n  git add -A\n  git commit%s -m \"%s\"\n  git push%s" % (
        ", ".join(ecrits), contourner, scene["message"], contourner))
    return 0


def commande_corriger(args):
    exiger_projet()
    scene = simulation.SCENES[args.scene]
    ecrits = simulation.ecrire_scene(args.scene, "correction", Path.cwd())
    # la faute est déjà dans un commit local : on le remplace, pour qu'elle ne reste pas dans l'historique
    deja = git(Path.cwd(), "log", "-1", "--format=%s", "origin/main..HEAD", verifier=False) == scene["message"]
    print("Code corrigé : %s\nÀ vous :\n  git add -A\n  git commit %s\n  git push" % (
        ", ".join(ecrits), "--amend --no-edit" if deja else '-m "%s"' % scene["message"]))
    return 0


def commande_fusionner(args):
    exiger_projet()
    exiger_propre()
    ici = Path.cwd()
    git(ici, "fetch", "-q", "--prune", "origin")
    if not args.branche:
        lignes = git(ici, "for-each-ref", "--no-merged", "origin/main", "--format=%(refname:lstrip=3)  (%(authorname), %(subject))", "refs/remotes/origin")
        print("Branches acceptées par le serveur, à fusionner :\n  %s" % (lignes.replace("\n", "\n  ") or "aucune pour l'instant"))
        return 0
    if not git(ici, "rev-parse", "-q", "--verify", "refs/remotes/origin/" + args.branche, verifier=False):
        raise Refus("la branche « %s » n'est pas sur le serveur. Tapez « fusionner » pour voir la liste." % args.branche)
    montrer("git", "switch", "-q", "main")
    montrer("git", "pull", "-q", "--ff-only", "origin", "main")
    try:
        montrer("git", "merge", "-q", "--no-ff", "-m", "Fusion de " + args.branche, "origin/" + args.branche)
    except Refus:
        git(ici, "merge", "--abort", verifier=False)
        raise
    montrer("git", "push", "-q")
    print("« %s » est dans main." % args.branche)
    return 0


COMMANDES = {"demarrer": commande_demarrer, "poste": commande_poste, "recevoir": commande_recevoir, "taches": commande_taches,
             "tache": commande_tache, "corriger": commande_corriger, "fusionner": commande_fusionner}


def main(argv=None):
    analyseur = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sous = analyseur.add_subparsers(dest="commande", required=True)
    demarrer = sous.add_parser("demarrer", help="serveur Git, tableau de bord et fil en direct")
    demarrer.add_argument("--port", type=int, default=PORT_DEFAUT)
    demarrer.add_argument("--recommencer", action="store_true", help="tout effacer et repartir d'un tableau de bord vide")
    poste = sous.add_parser("poste", help="ouvrir le terminal d'une personne")
    poste.add_argument("nom", nargs="?")
    poste.add_argument("--chef", action="store_true", help="ouvrir le poste du chef de projet")
    sous.add_parser("recevoir")
    sous.add_parser("taches")
    for nom in ("tache", "corriger"):
        sous.add_parser(nom).add_argument("scene", choices=list(simulation.SCENES))
    sous.add_parser("fusionner").add_argument("branche", nargs="?")
    args = analyseur.parse_args(argv)
    try:
        return COMMANDES[args.commande](args)
    except Refus as refus:
        print("Impossible : %s" % refus)
        return 64


if __name__ == "__main__":
    sys.exit(main())
