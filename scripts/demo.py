#!/usr/bin/env python3
"""Démonstration SecureGate : des commits et des pushs refusés, puis acceptés après correction.

Tout se passe dans un dossier temporaire : votre dépôt n'est pas modifié.
"""
import argparse
import io
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent


class Demo:
    def __init__(self, dossier, pause):
        self.dossier = dossier
        self.projet = dossier / "projet"
        self.pause = pause
        self.env = {cle: valeur for cle, valeur in os.environ.items() if not cle.startswith("GIT_")}
        self.resultats = []

    # ---------- affichage ----------
    def titre(self, numero, texte, explication):
        print("\n" + "=" * 72)
        print("SCÈNE %d/4 : %s" % (numero, texte))
        print(explication)
        print("=" * 72)
        if self.pause:
            input("[Entrée pour continuer] ")

    def lancer(self, *args):
        """Affiche puis exécute une commande dans le projet de démonstration. Retourne son code."""
        print("\n$ " + shlex.join(args), flush=True)
        commande = [sys.executable if a == "python3" else a for a in args]
        return subprocess.run(commande, cwd=self.projet, env=self.env).returncode

    def verifier(self, description, code, attendu_autorise):
        autorise = code == 0
        conforme = autorise == attendu_autorise
        attendu = "autorisé" if attendu_autorise else "refusé"
        obtenu = "autorisé" if autorise else "refusé (code %d)" % code
        print("\n>>> %s : attendu %s, obtenu %s : %s" % (description, attendu, obtenu,
                                                          "CONFORME" if conforme else "NON CONFORME"))
        self.resultats.append((description, attendu, obtenu, conforme))

    def note(self, texte):
        print("\n(le développeur modifie NOTES.md : %s)" % texte, flush=True)
        with open(self.projet / "NOTES.md", "a", encoding="utf-8") as fichier:
            fichier.write("- %s\n" % texte)

    # ---------- préparation ----------
    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.projet, env=self.env, check=True, capture_output=True, text=True)

    def preparer(self):
        self.projet.mkdir(parents=True)
        archive = subprocess.run(["git", "-C", str(RACINE), "archive", "--format=tar", "HEAD"],
                                 capture_output=True, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            try:
                tar.extractall(self.projet, filter="data")
            except TypeError:
                tar.extractall(self.projet)  # nosec B202  # archive produite juste au-dessus par notre propre « git archive »
        for nom in ("pre-commit", "pre-push", "post-commit"):
            os.chmod(self.projet / "hooks" / nom, 0o755)  # nosec B103  # un hook Git doit être exécutable
        os.symlink(RACINE / ".venv", self.projet / ".venv")
        self.git("init", "-q")
        self.git("symbolic-ref", "HEAD", "refs/heads/main")
        self.git("config", "user.name", "Demo SecureGate")
        self.git("config", "user.email", "demo@securegate.local")
        with open(self.projet / ".git" / "info" / "exclude", "a", encoding="utf-8") as fichier:
            fichier.write(".venv\nrapports/\n")
        (self.projet / "NOTES.md").write_text("# Notes de la démonstration\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "Projet initial")
        subprocess.run(["git", "init", "-q", "--bare", str(self.dossier / "depot.git")], check=True)
        self.git("remote", "add", "origin", str(self.dossier / "depot.git"))
        self.git("push", "-q", "-u", "origin", "main")
        self.git("config", "core.hooksPath", "hooks")  # les hooks ne sont actifs qu'à partir d'ici

    def nettoyer(self):
        lien = self.projet / ".venv"
        if lien.is_symlink():
            lien.unlink()
        shutil.rmtree(self.dossier, ignore_errors=True)

    # ---------- les scènes ----------
    def scene1(self):
        self.titre(1, "un commit sain",
                   "Le développeur modifie un fichier sans rien de dangereux : SecureGate laisse passer.")
        self.note("première note")
        self.lancer("git", "add", "-A")
        self.verifier("commit sain", self.lancer("git", "commit", "-q", "-m", "docs: première note"), True)

    def scene_defaut(self, numero, nom, titre, explication, motif):
        self.titre(numero, titre, explication)
        self.note("nouvelle fonctionnalité (%s)" % nom)
        self.lancer("python3", "scripts/defect.py", "inject", nom)
        self.lancer("git", "add", "-A")
        self.verifier("commit avec %s" % motif,
                      self.lancer("git", "commit", "-q", "-m", "feat: nouvelle fonctionnalité"), False)
        print("\n--- Le développeur lit le message, corrige le problème, puis recommence ---")
        self.lancer("python3", "scripts/defect.py", "fix", nom)
        self.lancer("git", "add", "-A")
        self.verifier("commit après correction",
                      self.lancer("git", "commit", "-q", "-m", "feat: nouvelle fonctionnalité"), True)

    def scene4(self):
        self.titre(4, "un test qui échoue : le commit passe, le push est bloqué",
                   "Le contrôle rapide du commit ne lance pas les tests. La chaîne complète du push, si.")
        self.note("fonctionnalité avec une erreur")
        self.lancer("python3", "scripts/defect.py", "inject", "bug")
        self.lancer("git", "add", "-A")
        self.verifier("commit avec un bug de test",
                      self.lancer("git", "commit", "-q", "-m", "feat: fonctionnalité"), True)
        self.verifier("push avec un bug de test", self.lancer("git", "push", "-q"), False)
        print("\n--- Le développeur corrige le bug, puis recommence ---")
        self.lancer("python3", "scripts/defect.py", "fix", "bug")
        self.lancer("git", "add", "-A")
        self.verifier("commit de la correction",
                      self.lancer("git", "commit", "-q", "-m", "fix: correction du bug"), True)
        self.verifier("push après correction", self.lancer("git", "push", "-q"), True)

    def bilan(self):
        print("\n" + "=" * 72)
        print("BILAN DE LA DÉMONSTRATION")
        print("=" * 72)
        for description, attendu, obtenu, conforme in self.resultats:
            print("  [%s] %-34s attendu : %-9s obtenu : %s" % (
                "OK" if conforme else "!!", description, attendu, obtenu))
        reussies = sum(1 for r in self.resultats if r[3])
        print("\n%d/%d résultats conformes." % (reussies, len(self.resultats)))
        if reussies == len(self.resultats):
            print("DÉMONSTRATION RÉUSSIE : SecureGate a bloqué chaque opération dangereuse.")
            return 0
        print("DÉMONSTRATION ÉCHOUÉE : un résultat ne correspond pas à l'attendu.")
        return 1


def main():
    analyseur = argparse.ArgumentParser(description="Démonstration de SecureGate (dossier temporaire).")
    analyseur.add_argument("--pause", action="store_true", help="attendre la touche Entrée entre les scènes")
    analyseur.add_argument("--keep", action="store_true", help="garder le dossier temporaire à la fin")
    args = analyseur.parse_args()

    if not (RACINE / ".venv" / "bin" / "python").exists():
        print("Environnement non installé. Lancez d'abord : sh scripts/install.sh")
        return 2
    demo = Demo(Path(tempfile.mkdtemp(prefix="securegate-demo-")), args.pause)
    try:
        print("SecureGate : démonstration (environ 1 minute, dans un dossier temporaire)")
        print("Votre dépôt n'est pas modifié. La démo utilise la dernière version commitée du projet.")
        demo.preparer()
        demo.scene1()
        demo.scene_defaut(2, "secret", "un secret écrit dans le code",
                          "Un mot de passe est copié dans la configuration : le commit doit être refusé.",
                          "un secret")
        demo.scene_defaut(3, "sqli", "une faille d'injection SQL",
                          "Une requête SQL est construite par concaténation : Bandit et Semgrep la détectent.",
                          "une faille SQL")
        demo.scene4()
        return demo.bilan()
    finally:
        if args.keep:
            print("\nDossier conservé : %s" % demo.dossier)
        else:
            demo.nettoyer()


if __name__ == "__main__":
    sys.exit(main())
