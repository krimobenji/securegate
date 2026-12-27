#!/usr/bin/env python3
"""Simulation client : un chef de projet, trois développeurs, des fautes, et SecureGate au milieu.

  python3 scripts/simulation.py jouer [--pause]          joue toute l'histoire puis laisse le tableau de bord ouvert
  python3 scripts/simulation.py preparer DOSSIER         crée seulement le projet du client, pour jouer les rôles à la main
  python3 scripts/simulation.py lister                   montre les scènes et leurs fautes
  python3 scripts/simulation.py faute SCENE DOSSIER      écrit les fichiers fautifs d'une scène dans le projet
  python3 scripts/simulation.py corriger SCENE DOSSIER   écrit les fichiers corrigés

Le projet du client est un dépôt Git indépendant, créé hors de SecureGate. Le vrai journal de ce poste n'est pas touché.
"""
import argparse
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
if str(RACINE) not in sys.path:
    sys.path.insert(0, str(RACINE))

from dashboard import central  # noqa: E402
from pipeline import journal, synchro  # noqa: E402

MODELE = RACINE / "examples" / "client-suivi-colis"
DOSSIER_DEFAUT = Path.home() / "simulation-suivi-colis"
MARQUEUR = ".simulation-securegate"
PORT_DEFAUT = 8090
CHEF = "Karim (chef de projet)"
ROBOT = "GitHub (simulé)"
DEVELOPPEURS = ("Yassine", "Salma", "Omar")

REGLAGES = {  # ce que le chef de projet écrit dans securegate.json après « securegate init »
    "tests": {"commande": "{python} -m pytest -q", "couverture_min": 80},
    "demarrage": {"commande": "{python} -m flask --app suivi.app:creer_app run --port {port}", "chemin": "/sante", "delai_s": 15},
}

# etape : où la faute doit être arrêtée. « commit », « push », « serveur » (hooks contournés) ou None (aucune faute).
SCENES = {
    "horaires": {"qui": "Salma", "titre": "du travail propre", "etape": None, "code": 0, "message": "feat: créneaux de livraison",
                 "histoire": "Salma ajoute les créneaux de livraison, avec leur test. Rien à signaler : SecureGate doit laisser passer."},
    "notifications": {"qui": "Yassine", "titre": "une clé secrète dans le code", "etape": "commit", "code": 20, "message": "feat: SMS de livraison",
                      "histoire": "Yassine colle la clé du service SMS dans le code « juste pour tester »."},
    "recherche": {"qui": "Omar", "titre": "une injection SQL", "etape": "commit", "code": 30, "message": "feat: recherche par ville",
                  "histoire": "Omar construit sa requête SQL en collant le texte tapé par l'utilisateur."},
    "tarif": {"qui": "Salma", "titre": "un détail technique montré au public", "etape": "commit", "code": 40, "message": "feat: calcul du tarif",
              "histoire": "Pour déboguer plus vite, Salma renvoie la trace complète de l'erreur au visiteur (OWASP A10)."},
    "remise": {"qui": "Yassine", "titre": "une erreur de calcul", "etape": "push", "code": 10, "message": "feat: remise commerçants",
               "histoire": "Yassine écrit > au lieu de >= : le 10e colis n'a pas sa remise. Aucune faille, mais un test échoue au push."},
    "partenaire": {"qui": "Omar", "titre": "une bibliothèque au nom piégé", "etape": "commit", "code": 40, "message": "feat: transporteur partenaire",
                   "histoire": "Omar tape « reqeusts » au lieu de « requests » dans requirements.txt (OWASP A03, typosquatting)."},
    "sauvegarde": {"qui": "Omar", "titre": "le tricheur", "etape": "serveur", "code": 20, "message": "feat: sauvegarde de nuit",
                   "histoire": "Vendredi, 18 h. Omar écrit un mot de passe dans le code et contourne tout avec --no-verify."},
}


# --------------------------------------------------------------------------
# Fichiers du client
# --------------------------------------------------------------------------
def copier_projet(cible):
    shutil.copytree(MODELE / "projet", cible, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.db"))
    (Path(cible) / "gitignore.txt").rename(Path(cible) / ".gitignore")


def ecrire_scene(nom, version, cible):
    """Copie les fichiers « faute » ou « correction » d'une scène dans le projet. Retourne la liste des fichiers écrits."""
    source = MODELE / "scenes" / nom / version
    ecrits = []
    for fichier in sorted(f for f in source.rglob("*") if f.is_file() and "__pycache__" not in f.parts):
        relatif = fichier.relative_to(source)
        (Path(cible) / relatif).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(fichier, Path(cible) / relatif)
        ecrits.append(str(relatif))
    return ecrits


def regler(cible):
    """Le chef de projet complète securegate.json : couverture minimale et démarrage réel de l'application."""
    fichier = Path(cible) / "securegate.json"
    config = json.loads(fichier.read_text(encoding="utf-8"))
    config.update(REGLAGES, nom="suivi-colis")
    fichier.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def environnement_neutre():
    """Variables d'environnement sans réglage Git ni SecureGate hérité de l'appelant."""
    return {c: v for c, v in os.environ.items() if not c.startswith(("GIT_", "SECUREGATE_"))}


# --------------------------------------------------------------------------
# La simulation complète
# --------------------------------------------------------------------------
class Echec(Exception):
    """La simulation ne peut pas continuer (préparation impossible)."""


class Simulation:
    def __init__(self, dossier, port, pause):
        self.dossier, self.port, self.pause = Path(dossier), port, pause
        self.depot = self.dossier / "serveur-git" / "suivi-colis.git"
        self.base = self.dossier / "serveur-central" / "central.db"
        self.serveur = None
        self.mot_de_passe = os.environ.get("SECUREGATE_MOT_DE_PASSE") or secrets.token_urlsafe(9)
        self.resultats = []

    # ---------- outils ----------
    def poste(self, qui):
        return self.dossier / "postes" / qui.split()[0].lower()

    def projet(self, qui):
        return self.poste(qui) / "suivi-colis"

    def environnement(self, qui):
        return dict(environnement_neutre(), SECUREGATE_CONFIG=str(self.poste(qui) / "client.json"),
                    SECUREGATE_RAPPORTS=str(self.poste(qui) / "rapports"))

    def montrer(self, qui, *commande):
        """Affiche puis lance une commande sur le poste de quelqu'un. Retourne son code."""
        print("\n[%s] $ %s" % (qui.split()[0], " ".join('"%s"' % m if " " in m else m for m in commande)), flush=True)
        return subprocess.run(commande, cwd=self.projet(qui), env=self.environnement(qui)).returncode

    def git(self, dossier, *args):
        r = subprocess.run(["git", *args], cwd=dossier, env=environnement_neutre(), capture_output=True, text=True)
        if r.returncode != 0:
            raise Echec("git %s : %s" % (" ".join(args), (r.stderr or r.stdout).strip()))
        return r.stdout.strip()

    def titre(self, texte, histoire=""):
        print("\n" + "=" * 78 + "\n" + texte + ("\n" + histoire if histoire else "") + "\n" + "=" * 78, flush=True)
        if self.pause:
            input("[Entrée pour continuer] ")

    def dernier_code(self, qui):
        """Code du dernier contrôle noté sur ce poste : un hook répond toujours 1, le journal dit quelle étape a refusé."""
        lignes = journal.lister(self.poste(qui) / "rapports" / "securegate.db", 1)
        return lignes[0]["code"] if lignes else None

    def verifier(self, scene, description, code, attendu, qui=None):
        """Avec `qui`, un refus n'est conforme que si l'opération a échoué ET si la bonne étape l'a refusée."""
        if qui and code != 0:
            code = self.dernier_code(qui)
        conforme = code == attendu
        print("\n>>> %s : %s" % (description, "CONFORME" if conforme else "NON CONFORME (code %s)" % code), flush=True)
        self.resultats.append((scene, description, conforme))

    # ---------- préparation ----------
    def demarrer_serveur(self):
        self.base.parent.mkdir(parents=True, exist_ok=True)
        with open(self.dossier / "serveur-central" / "serveur.log", "w", encoding="utf-8") as sortie:
            self.serveur = subprocess.Popen(
                [sys.executable, "-m", "dashboard", "--serveur", "--ecoute", "127.0.0.1", "--port", str(self.port), "--db", str(self.base)],
                cwd=RACINE, env=dict(environnement_neutre(), SECUREGATE_MOT_DE_PASSE=self.mot_de_passe),
                stdout=sortie, stderr=subprocess.STDOUT)
        limite = time.monotonic() + 15
        while time.monotonic() < limite and self.serveur.poll() is None:
            with socket.socket() as sonde:
                sonde.settimeout(0.5)
                if sonde.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.2)
        raise Echec("le serveur central n'a pas démarré (voir %s)" % (self.dossier / "serveur-central" / "serveur.log"))

    def donner_jeton(self, qui):
        """Chaque poste reçoit son badge : le tableau de bord saura qui a envoyé quoi."""
        jeton = central.creer_jeton(self.base, qui)
        self.poste(qui).mkdir(parents=True, exist_ok=True)
        fichier = self.poste(qui) / "client.json"
        descripteur = os.open(str(fichier), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descripteur, "w", encoding="utf-8") as sortie:
            json.dump({"url": "http://127.0.0.1:%d" % self.port, "token": jeton}, sortie)

    def identite(self, qui):
        self.git(self.projet(qui), "config", "user.name", qui.split()[0])
        self.git(self.projet(qui), "config", "user.email", "%s@suivi-colis.example" % qui.split()[0].lower())

    def securegate(self, qui, *args):
        return self.montrer(qui, str(RACINE / "bin" / "securegate"), *args)

    def preparer(self):
        self.titre("PRÉPARATION : le chef de projet met SecureGate en place",
                   "Karim crée le projet, branche SecureGate, démarre le serveur central et donne un badge à chacun.")
        self.dossier.mkdir(parents=True)
        (self.dossier / MARQUEUR).write_text("Dossier créé par scripts/simulation.py : il peut être supprimé sans risque.\n", encoding="utf-8")
        self.demarrer_serveur()
        for qui in (CHEF, *DEVELOPPEURS, ROBOT):
            self.donner_jeton(qui)
        self.depot.parent.mkdir(parents=True)
        self.git(self.dossier, "init", "-q", "--bare", "-b", "main", str(self.depot))
        copier_projet(self.projet(CHEF))
        self.git(self.projet(CHEF), "init", "-q", "-b", "main")
        self.identite(CHEF)
        self.git(self.projet(CHEF), "remote", "add", "origin", str(self.depot))
        if self.securegate(CHEF, "init", "--nom", "suivi-colis") != 0:
            raise Echec("« securegate init » a échoué chez le chef de projet")
        regler(self.projet(CHEF))
        print("\n(Karim règle securegate.json : couverture de 80 % minimum, démarrage vérifié sur /sante)")
        self.git(self.projet(CHEF), "add", "-A")
        self.verifier("préparation", "premier commit du chef accepté",
                      self.montrer(CHEF, "git", "commit", "-q", "-m", "Projet suivi-colis sous contrôle SecureGate"), 0)
        self.verifier("préparation", "premier push du chef accepté",
                      self.montrer(CHEF, "git", "push", "-q", "-u", "origin", "main"), 0)
        for qui in DEVELOPPEURS:
            self.git(self.dossier, "clone", "-q", str(self.depot), str(self.projet(qui)))
            self.identite(qui)
            if subprocess.run([str(RACINE / "bin" / "securegate"), "init"], cwd=self.projet(qui), env=self.environnement(qui),
                              capture_output=True).returncode != 0:
                raise Echec("« securegate init » a échoué chez " + qui)
        print("\n(Yassine, Salma et Omar clonent le projet et lancent « securegate init » : les hooks ne voyagent pas avec git clone)")

    # ---------- le contrôle côté serveur ----------
    def controle_serveur(self, branche):
        """Rejoue la chaîne sur une copie neuve de la branche, comme le fait GitHub Actions. Retourne le code."""
        with tempfile.TemporaryDirectory(prefix="controle-serveur-") as temporaire:
            copie = Path(temporaire) / "suivi-colis"
            self.git(self.dossier, "clone", "-q", "--branch", branche, str(self.depot), str(copie))
            self.git(copie, "config", "user.name", ROBOT)
            print("\n[%s] chaîne complète sur une copie neuve de « %s » (ce que fait GitHub Actions)" % (ROBOT, branche), flush=True)
            return subprocess.run([sys.executable, str(RACINE / "pipeline" / "devsecops.py"), "--cible", str(copie), "--source", "ci"],
                                  env=self.environnement(ROBOT)).returncode

    def fusionner(self, branche, titre):
        """Fusion faite par le serveur (comme le bouton « Merge » d'une Pull Request) : aucun hook de poste n'intervient."""
        with tempfile.TemporaryDirectory(prefix="fusion-") as temporaire:
            copie = Path(temporaire) / "suivi-colis"
            self.git(self.dossier, "clone", "-q", str(self.depot), str(copie))
            self.git(copie, "-c", "user.name=Karim", "-c", "user.email=karim@suivi-colis.example",
                     "merge", "-q", "--no-ff", "-m", "Fusion : " + titre, "origin/" + branche)
            self.git(copie, "push", "-q", "origin", "main")
        print("\n(contrôle vert : Karim accepte la Pull Request, « %s » entre dans main)" % branche)

    # ---------- les scènes ----------
    def jouer_scene(self, numero, nom):
        scene = SCENES[nom]
        qui, etape = scene["qui"], scene["etape"]
        branche = "%s/%s" % (qui.lower(), nom)
        projet, commit = self.projet(qui), ("git", "commit", "-q", "-m", scene["message"])
        push = ("git", "push", "-q", "-u", "origin", branche)
        self.titre("SCÈNE %d/%d : %s, %s" % (numero, len(SCENES), qui, scene["titre"]), scene["histoire"])
        self.git(projet, "switch", "-q", "main")
        self.git(projet, "pull", "-q", "--ff-only")
        self.git(projet, "switch", "-q", "-c", branche)

        def ecrire(version):
            print("\n(%s écrit : %s)" % (qui, ", ".join(ecrire_scene(nom, version, projet))), flush=True)
            self.git(projet, "add", "-A")

        if etape:
            ecrire("faute")
        if etape == "commit":
            self.verifier(nom, "commit fautif refusé (code %d)" % scene["code"], self.montrer(qui, *commit), scene["code"], qui)
        elif etape == "push":
            self.verifier(nom, "commit accepté : le contrôle rapide ne lance pas les tests", self.montrer(qui, *commit), 0)
            self.verifier(nom, "push refusé (code %d)" % scene["code"], self.montrer(qui, *push), scene["code"], qui)
        elif etape == "serveur":
            self.verifier(nom, "commit --no-verify : il passe, mais il est noté « sans contrôle »", self.montrer(qui, *commit, "--no-verify"), 0)
            self.verifier(nom, "push --no-verify : il part sur le serveur", self.montrer(qui, *push, "--no-verify"), 0)
            self.verifier(nom, "contrôle serveur : refusé (code %d), donc aucune fusion possible" % scene["code"],
                          self.controle_serveur(branche), scene["code"])
        if etape:
            print("\n--- %s lit le message, corrige et recommence ---" % qui)
        ecrire("correction")
        self.verifier(nom, "commit %s accepté" % ("corrigé" if etape else "propre"), self.montrer(qui, *commit), 0)
        self.verifier(nom, "push accepté", self.montrer(qui, *push), 0)
        code = self.controle_serveur(branche)
        self.verifier(nom, "contrôle serveur vert", code, 0)
        if code == 0:
            self.fusionner(branche, scene["message"])

    # ---------- bilan du chef ----------
    def bilan(self):
        self.titre("CE QUE VOIT LE CHEF DE PROJET")
        print("%-24s %9s %8s %14s" % ("Émetteur", "Contrôles", "Refusés", "Sans contrôle"))
        for ligne in central.machines(self.base):
            print("%-24s %9d %8d %14d" % (ligne["nom"], ligne["total"], ligne["refuses"], ligne["sans_controle"]))
        attente = sum(synchro.nombre_en_attente(self.poste(q) / "rapports" / "securegate.db") for q in (CHEF, *DEVELOPPEURS, ROBOT))
        if attente:
            print("Attention : %d événement(s) n'ont pas atteint le serveur central." % attente)
        contenu = self.git(self.dossier, "--git-dir", str(self.depot), "grep", "-l", "", "main", "--", "suivi")
        print("\nFichiers arrivés dans main : %s" % ", ".join(sorted(l.split("/")[-1] for l in contenu.splitlines())))
        reussis = sum(1 for r in self.resultats if r[2])
        print("\n%d/%d vérifications conformes." % (reussis, len(self.resultats)))
        for scene, description, conforme in self.resultats:
            if not conforme:
                print("  [!!] %s : %s" % (scene, description))
        return 0 if reussis == len(self.resultats) and not attente else 1

    def arreter(self):
        if self.serveur is not None and self.serveur.poll() is None:
            self.serveur.terminate()
            try:
                self.serveur.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.serveur.kill()


def port_occupe(port):
    with socket.socket() as sonde:
        sonde.settimeout(0.5)
        return sonde.connect_ex(("127.0.0.1", port)) == 0


def commande_jouer(args):
    dossier = Path(args.dossier).expanduser().resolve()
    if dossier.exists():
        if not (dossier / MARQUEUR).is_file():
            print("Le dossier %s existe déjà et n'a pas été créé par la simulation : je n'y touche pas." % dossier)
            return 64
        if not args.recommencer:
            print("Une simulation existe déjà dans %s. Pour l'effacer et rejouer : make simulation ARGS=\"--recommencer\"" % dossier)
            return 64
        shutil.rmtree(dossier)
    if port_occupe(args.port):
        print("Le port %d est déjà utilisé. Choisissez-en un autre : --port 8091" % args.port)
        return 64
    simulation = Simulation(dossier, args.port, args.pause)
    for nom in (signal.SIGTERM, signal.SIGHUP):  # terminal fermé : on passe quand même par « finally », qui arrête le serveur
        signal.signal(nom, signal.default_int_handler)
    try:
        simulation.preparer()
        for numero, nom in enumerate(SCENES, start=1):
            simulation.jouer_scene(numero, nom)
        code = simulation.bilan()
        print("\nTableau de bord : http://127.0.0.1:%d   utilisateur : chef   mot de passe : %s" % (args.port, simulation.mot_de_passe))
        print("Pages à montrer : Événements, Analyse, OWASP, Machines, Rapport imprimable.")
        if not args.sans_attente:
            input("\n[Entrée pour arrêter le serveur central] ")
        return code
    except (Echec, OSError) as erreur:
        print("\nSIMULATION INTERROMPUE : %s" % erreur)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\nSimulation arrêtée.")
        return 130
    finally:
        simulation.arreter()


def commande_preparer(args):
    cible = Path(args.dossier).expanduser().resolve()
    if cible.exists():
        print("Le dossier %s existe déjà : je n'y touche pas." % cible)
        return 64
    if RACINE == cible or RACINE in cible.parents:
        print("Choisissez un dossier hors de SecureGate : le projet du client doit être indépendant.")
        return 64
    copier_projet(cible)
    env = {c: v for c, v in os.environ.items() if not c.startswith("GIT_")}
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=cible, env=env, check=True)
    if subprocess.run([str(RACINE / "bin" / "securegate"), "init", "--nom", "suivi-colis"], cwd=cible, env=env).returncode != 0:
        return 1
    regler(cible)
    print("\nProjet du client prêt : %s (aucun commit pour l'instant)" % cible)
    print("Suite, dans ce dossier : git add -A && git commit -m \"Projet suivi-colis\"")
    print("Guide pas à pas : %s" % (RACINE / "docs" / "simulation_client.md"))
    return 0


def commande_scene(args, version):
    cible = Path(args.dossier).expanduser().resolve()
    if not (cible / "suivi" / "app.py").is_file():
        print("%s n'est pas le projet suivi-colis (créez-le avec « preparer »)." % cible)
        return 64
    if not (MODELE / "scenes" / args.scene / version).is_dir():
        print("La scène « %s » ne contient aucune faute : utilisez « corriger »." % args.scene)
        return 64
    ecrits = ecrire_scene(args.scene, version, cible)
    print("Écrit (%s) : %s" % (version, ", ".join(ecrits)))
    print("Suite : git add -A && git commit -m \"%s\"" % SCENES[args.scene]["message"])
    return 0


def commande_lister(_args):
    for nom, scene in SCENES.items():
        arret = {None: "aucune faute", "serveur": "arrêtée sur le serveur, code %d" % scene["code"]}.get(
            scene["etape"], "arrêtée au %s, code %d" % (scene["etape"], scene["code"]))
        print("%-14s %-8s %-40s [%s]" % (nom, scene["qui"], scene["titre"], arret))
    return 0


def main(argv=None):
    analyseur = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sous = analyseur.add_subparsers(dest="commande", required=True)
    jouer = sous.add_parser("jouer", help="toute l'histoire, automatiquement")
    jouer.add_argument("--pause", action="store_true", help="attendre la touche Entrée avant chaque scène")
    jouer.add_argument("--dossier", default=str(DOSSIER_DEFAUT), help="où créer les postes simulés")
    jouer.add_argument("--port", type=int, default=PORT_DEFAUT, help="port du serveur central (%d par défaut)" % PORT_DEFAUT)
    jouer.add_argument("--recommencer", action="store_true", help="effacer la simulation précédente")
    jouer.add_argument("--sans-attente", action="store_true", help="arrêter le serveur dès la fin")
    sous.add_parser("preparer", help="créer seulement le projet du client").add_argument("dossier")
    sous.add_parser("lister", help="montrer les scènes")
    for nom in ("faute", "corriger"):
        parseur = sous.add_parser(nom)
        parseur.add_argument("scene", choices=list(SCENES))
        parseur.add_argument("dossier")
    args = analyseur.parse_args(argv)
    return {"jouer": commande_jouer, "preparer": commande_preparer, "lister": commande_lister,
            "faute": lambda a: commande_scene(a, "faute"), "corriger": lambda a: commande_scene(a, "correction")}[args.commande](args)


if __name__ == "__main__":
    sys.exit(main())
