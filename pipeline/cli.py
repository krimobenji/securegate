#!/usr/bin/env python3
"""securegate : brancher SecureGate sur n'importe quel projet Python.

  securegate init      installe les hooks Git, crée securegate.json et le contrôle GitHub Actions du projet
  securegate check     lance la chaîne de contrôle maintenant, sans faire de commit
  securegate status    montre ce qui est installé et ce qui manque
  securegate retirer   enlève les hooks SecureGate de ce projet
"""
import argparse
import importlib.util
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

try:
    from pipeline import ci_client, journal, projet, synchro
except ImportError:  # lancé comme script
    import ci_client
    import journal
    import projet
    import synchro

MOTEUR = Path(__file__).resolve().parent.parent
MARQUEUR_HOOK = "# SECUREGATE-HOOK"
SUFFIXE_SAUVEGARDE = ".avant-securegate"
HOOKS = ("pre-commit", "pre-push", "post-commit")
CODE_USAGE = 64

GABARIT_CONTROLE = """#!/bin/sh
# SECUREGATE-HOOK : généré par « securegate init » sur ce poste. Ne le modifiez pas : relancez « securegate init --forcer ».
MOTEUR=%(moteur)s
CIBLE=$(git rev-parse --show-toplevel) || exit 1
cd "$CIBLE" || exit 1
if [ -x "$MOTEUR/.venv/bin/python" ]; then PY="$MOTEUR/.venv/bin/python"; else PY=python3; fi
if [ ! -f "$MOTEUR/pipeline/devsecops.py" ]; then
    echo "SecureGate est introuvable ($MOTEUR). Relancez « securegate init --forcer » depuis ce projet."
    exit 1
fi
echo "SecureGate : %(titre)s"
"$PY" "$MOTEUR/pipeline/devsecops.py" --cible "$CIBLE" %(options)s
CODE=$?
if [ "$CODE" -ne 0 ]; then
    echo ""
    echo "%(refus)s par SecureGate (code $CODE)."
    echo "Corrigez le problème indiqué ci-dessus, puis recommencez."
    exit 1
fi
echo ""
echo "SecureGate : %(accord)s."
exit 0
"""

GABARIT_LIAISON = """#!/bin/sh
# SECUREGATE-HOOK : généré par « securegate init » sur ce poste. Relie le commit à son contrôle (ne bloque jamais).
MOTEUR=%(moteur)s
CIBLE=$(git rev-parse --show-toplevel) || exit 0
cd "$CIBLE" || exit 0
if [ -x "$MOTEUR/.venv/bin/python" ]; then PY="$MOTEUR/.venv/bin/python"; else PY=python3; fi
"$PY" "$MOTEUR/pipeline/journal.py" lier-commit --cible "$CIBLE" >/dev/null 2>&1
exit 0
"""


def contenu_hook(nom, moteur=MOTEUR):
    commun = {"moteur": shlex.quote(str(moteur))}
    if nom == "pre-commit":
        return GABARIT_CONTROLE % dict(commun, titre="contrôle avant commit (étapes 3 à 5)",
                                       options="--stages 3-5 --source pre-commit", refus="COMMIT REFUSÉ",
                                       accord="commit autorisé")
    if nom == "pre-push":
        return GABARIT_CONTROLE % dict(commun, titre="contrôle complet avant push (étapes 1 à 5)",
                                       options="--source pre-push", refus="PUSH REFUSÉ", accord="push autorisé")
    return GABARIT_LIAISON % commun


def git(dossier, *args):
    try:
        r = subprocess.run(["git", *args], cwd=dossier, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""
    return r.returncode, r.stdout.strip()


def resoudre_cible(chemin):
    """Racine du dépôt Git qui contient `chemin` (dossier courant par défaut). Retourne (dossier, erreur)."""
    depart = Path(chemin or ".").expanduser().resolve()
    if not depart.is_dir():
        return None, "le dossier %s n'existe pas" % depart
    code, sortie = git(depart, "rev-parse", "--show-toplevel")
    if code != 0 or not sortie:
        return None, "%s n'est pas un dépôt Git. Lancez d'abord : git init" % depart
    return Path(sortie).resolve(), None


def dossier_des_hooks(cible):
    """Retourne (dossier, dossier_personnalise) : dossier_personnalise vaut le core.hooksPath s'il est défini."""
    _, perso = git(cible, "config", "--get", "core.hooksPath")
    _, chemin = git(cible, "rev-parse", "--git-path", "hooks")
    dossier = Path(chemin)
    return (dossier if dossier.is_absolute() else Path(cible) / dossier), perso or None


def est_hook_securegate(fichier):
    try:
        return MARQUEUR_HOOK in Path(fichier).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False


def etat_hook(dossier, nom):
    fichier = Path(dossier) / nom
    if not fichier.exists():
        return "absent"
    if not est_hook_securegate(fichier):
        return "autre"
    return "installé" if os.access(fichier, os.X_OK) else "non exécutable"


# --- init ----------------------------------------------------------------------

def commande_init(args):
    cible, erreur = resoudre_cible(args.cible)
    if erreur:
        print("Erreur : %s" % erreur)
        return CODE_USAGE
    if cible == MOTEUR:
        print("Ce dossier est SecureGate lui-même : il s'installe avec « sh scripts/install.sh », pas avec « securegate init ».")
        return CODE_USAGE
    proposition = projet.proposer(cible)
    if not proposition["sources"]:
        print("Aucun code Python trouvé dans %s : SecureGate ne contrôle que les projets Python pour l'instant." % cible)
        return 1
    dossier_hooks, perso = dossier_des_hooks(cible)
    if perso and not args.forcer:
        print("Ce dépôt utilise un dossier de hooks personnalisé (core.hooksPath = %s)." % perso)
        print("SecureGate ne le modifie pas, pour ne pas casser vos outils (husky, pre-commit...).")
        print("Si vous voulez quand même continuer : securegate init --forcer")
        return 1
    conflits = [n for n in HOOKS if etat_hook(dossier_hooks, n) == "autre"]
    if conflits and not args.forcer:
        print("Ce dépôt a déjà ses propres hooks : %s." % ", ".join(conflits))
        print("SecureGate ne les écrase pas. Avec --forcer, ils sont sauvegardés (*%s) puis remplacés." % SUFFIXE_SAUVEGARDE)
        return 1

    print("SecureGate : installation sur le projet « %s » (%s)" % (proposition["nom"], cible))
    fichier_config = Path(cible) / projet.NOM_FICHIER
    if fichier_config.exists() and not args.forcer:
        try:
            config, _ = projet.charger(cible)
        except projet.ConfigInvalide as erreur:
            print("Erreur : %s est invalide : %s\nCorrigez-le, ou relancez avec --forcer pour le régénérer." % (projet.NOM_FICHIER, erreur))
            return 1
        print("[1/4] Configuration : %s déjà présent, conservé" % projet.NOM_FICHIER)
    else:
        if args.nom:
            proposition["nom"] = args.nom
        try:
            config = projet.valider(cible, proposition)
        except projet.ConfigInvalide as erreur:
            print("Erreur : %s" % erreur)
            return 1
        projet.ecrire(cible, config)
        print("[1/4] Configuration : %s créé (à commiter : toute l'équipe contrôle la même chose)" % projet.NOM_FICHIER)
    print("      sources contrôlées : %s ; tests : %s" % (", ".join(config["sources"]),
                                                          "oui" if config["tests"] else "aucun détecté"))

    dossier_hooks.mkdir(parents=True, exist_ok=True)
    for nom in HOOKS:
        fichier = dossier_hooks / nom
        if etat_hook(dossier_hooks, nom) == "autre":
            shutil.move(str(fichier), str(fichier) + SUFFIXE_SAUVEGARDE)
        fichier.write_text(contenu_hook(nom), encoding="utf-8")
        fichier.chmod(0o755)
    print("[2/4] Hooks Git : %s installés dans %s" % (", ".join(HOOKS), dossier_hooks))

    print("[3/4] GitHub Actions : %s" % installer_ci(cible, args))
    print("[4/4] Liaison : %s" % liaison_serveur())
    print("\nTerminé. Étape suivante : « securegate check » pour lancer un premier contrôle.")
    print("Ensuite, chaque git commit et git push de ce projet est contrôlé automatiquement.")
    if not config["tests"]:
        print("Remarque : aucun test détecté, l'étape 1 sera « non applicable » (voir securegate.json).")
    return 0


def installer_ci(cible, args):
    """Écrit le contrôle côté serveur du projet (non contournable). Retourne la phrase à afficher."""
    if args.sans_ci:
        return "non créé (--sans-ci) : les contrôles locaux restent contournables avec --no-verify"
    if not ci_client.heberge_sur_github(cible):
        return "non créé : ce dépôt n'est pas hébergé sur GitHub"
    fichier = Path(cible) / ci_client.CHEMIN
    if fichier.exists() and not args.forcer:
        return "%s déjà présent, conservé" % ci_client.CHEMIN
    moteur = ci_client.reference_du_moteur(MOTEUR)
    if moteur is None:
        return "non créé : version publiée de SecureGate introuvable (le moteur n'est pas un clone de GitHub)"
    fichier.parent.mkdir(parents=True, exist_ok=True)
    fichier.write_text(ci_client.contenu(*moteur), encoding="utf-8")
    return ("%s créé (à commiter). Rendez ensuite le contrôle « %s » obligatoire sur la branche principale"
            % (ci_client.CHEMIN, ci_client.NOM_DU_CONTROLE))


def liaison_serveur():
    config = synchro.lire_config()
    if config is None:
        return "aucun serveur central configuré (contrôles gardés sur ce poste ; « make connecter URL=... » pour l'équipe)"
    return "serveur central %s" % config["url"]


# --- check ---------------------------------------------------------------------

def commande_check(args):
    cible, erreur = resoudre_cible(args.cible)
    if erreur:
        print("Erreur : %s" % erreur)
        return CODE_USAGE
    try:
        from pipeline import devsecops
    except ImportError:
        import devsecops
    argv = ["--source", "manuel"]
    if cible != MOTEUR:
        argv += ["--cible", str(cible)]
    if args.stages:
        argv += ["--stages", args.stages]
    argv += ["--keep-going"] * bool(args.keep_going) + ["--strict"] * bool(args.strict)
    return devsecops.main(argv)


# --- status --------------------------------------------------------------------

def commande_status(args):
    cible, erreur = resoudre_cible(args.cible)
    if erreur:
        print("Erreur : %s" % erreur)
        return CODE_USAGE
    problemes = 0
    print("Moteur SecureGate : %s" % MOTEUR)
    for module in ("bandit", "pytest"):
        present = importlib.util.find_spec(module) is not None
        print("  outil %-8s : %s" % (module, "présent" if present else "MANQUANT (make setup)"))
        problemes += not present
    semgrep = (Path(sys.executable).parent / "semgrep").exists() or shutil.which("semgrep")
    print("  outil semgrep  : %s" % ("présent" if semgrep else "MANQUANT (make setup)"))
    problemes += not semgrep
    print("\nProjet : %s" % cible)
    try:
        config, origine = projet.charger(cible)
    except projet.ConfigInvalide as erreur:
        print("  configuration  : INVALIDE : %s" % erreur)
        return 1
    print("  configuration  : %s (%s)" % (projet.NOM_FICHIER if origine == projet.NOM_FICHIER else "aucun fichier", origine))
    print("  nom du projet  : %s" % config["nom"])
    print("  sources        : %s" % ", ".join(config["sources"]))
    print("  tests          : %s" % (config["tests"]["commande"] if config["tests"] else "aucun (étape 1 non applicable)"))
    print("  démarrage      : %s" % (config["demarrage"]["commande"] if config["demarrage"] else "non configuré (étape 2 non applicable)"))
    dossier_hooks, perso = dossier_des_hooks(cible)
    print("\nHooks Git (%s)" % dossier_hooks)
    for nom in HOOKS:
        etat = etat_hook(dossier_hooks, nom)
        print("  %-12s : %s" % (nom, etat))
        problemes += etat != "installé"
    print("\nGitHub Actions  : %s" % ("%s présent" % ci_client.CHEMIN if (cible / ci_client.CHEMIN).exists()
                                      else "absent (les contrôles locaux sont contournables) : securegate init"))
    print("Serveur central : %s" % liaison_serveur())
    print("Événements en attente d'envoi : %d" % synchro.nombre_en_attente(journal.BASE_PAR_DEFAUT))
    if problemes:
        print("\nÀ corriger : %d point(s). Pour les hooks : securegate init" % problemes)
        return 1
    print("\nTout est en place.")
    return 0


# --- retirer -------------------------------------------------------------------

def commande_retirer(args):
    cible, erreur = resoudre_cible(args.cible)
    if erreur:
        print("Erreur : %s" % erreur)
        return CODE_USAGE
    dossier_hooks, _ = dossier_des_hooks(cible)
    retires = []
    for nom in HOOKS:
        fichier = dossier_hooks / nom
        if etat_hook(dossier_hooks, nom) in ("installé", "non exécutable"):
            fichier.unlink()
            retires.append(nom)
            sauvegarde = Path(str(fichier) + SUFFIXE_SAUVEGARDE)
            if sauvegarde.exists():
                shutil.move(str(sauvegarde), str(fichier))
                print("Votre ancien hook %s a été restauré." % nom)
    print("Hooks SecureGate retirés : %s." % (", ".join(retires) if retires else "aucun (rien à retirer)"))
    print("Le fichier %s est conservé (supprimez-le à la main si vous le souhaitez)." % projet.NOM_FICHIER)
    return 0


def main(argv=None):
    analyseur = argparse.ArgumentParser(prog="securegate", description=__doc__,
                                        formatter_class=argparse.RawDescriptionHelpFormatter)
    sous = analyseur.add_subparsers(dest="commande", required=True)
    for nom, aide in (("init", "installer SecureGate sur le projet"), ("check", "lancer un contrôle maintenant"),
                      ("status", "voir l'état de l'installation"), ("retirer", "enlever les hooks SecureGate")):
        parseur = sous.add_parser(nom, help=aide)
        parseur.add_argument("--cible", metavar="DOSSIER", help="projet visé (dossier courant par défaut)")
        if nom == "init":
            parseur.add_argument("--forcer", action="store_true", help="remplacer les hooks existants (sauvegardés) / régénérer securegate.json")
            parseur.add_argument("--sans-ci", action="store_true", help="ne pas créer le contrôle GitHub Actions")
            parseur.add_argument("--nom", help="nom du projet dans le tableau de bord (dossier par défaut)")
        if nom == "check":
            parseur.add_argument("--stages", metavar="LISTE", help="par exemple 3-5")
            parseur.add_argument("--keep-going", action="store_true", help="lister tous les problèmes")
            parseur.add_argument("--strict", action="store_true", help="Bandit signale aussi la gravité faible")
    args = analyseur.parse_args(argv)
    return {"init": commande_init, "check": commande_check, "status": commande_status,
            "retirer": commande_retirer}[args.commande](args)


if __name__ == "__main__":
    sys.exit(main())
