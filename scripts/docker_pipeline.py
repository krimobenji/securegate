"""Lance la chaîne SecureGate dans Docker et enregistre le résultat dans le journal de l'hôte."""
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
from pipeline import journal, synchro  # noqa: E402

ENV_DOCKER = ["-e", "SECUREGATE_SOURCE=docker", "-e", "SECUREGATE_EMIT_EVENT=1"]


def extraire_evenement(sortie):
    """Retourne (événement ou None, sortie sans la ligne marqueur)."""
    evenement, lignes = None, []
    for ligne in sortie.splitlines():
        if ligne.startswith(journal.MARQUEUR):
            # nosemgrep: securegate-owasp-a10-erreur-avalee (voulu : une ligne illisible est simplement ignorée)
            try:
                evenement = json.loads(ligne[len(journal.MARQUEUR):])
            except ValueError:
                pass
        else:
            lignes.append(ligne)
    return evenement, "\n".join(lignes) + "\n"


def completer(evenement, racine):
    """Le conteneur ne connaît pas l'identité Git de l'hôte : on la complète ici."""
    contexte = journal.contexte_git(racine)
    evenement["source"] = "docker"
    evenement["branche"] = contexte["branche"]
    evenement["auteur"] = contexte["auteur"]
    evenement["commit_hash"] = contexte["commit"]
    evenement["message"] = contexte["message"]
    evenement["projet"] = Path(racine).name
    return evenement


def main():
    try:
        construction = subprocess.run(["docker", "compose", "build", "securegate"], cwd=RACINE)
    except OSError:
        print("Docker est introuvable : installez Docker Desktop (voir make doctor).")
        return 2
    if construction.returncode != 0:
        print("La construction de l'image a échoué : aucun contrôle effectué.")
        return 2
    resultat = subprocess.run(["docker", "compose", "run", "--rm", "-T", *ENV_DOCKER, "securegate"],
                              cwd=RACINE, capture_output=True, text=True)
    evenement, sortie = extraire_evenement(resultat.stdout)
    sys.stdout.write(sortie)
    sys.stderr.write(resultat.stderr)
    if evenement is not None:
        try:
            journal.enregistrer(RACINE / "rapports" / "securegate.db", completer(evenement, RACINE))
            synchro.envoyer(RACINE / "rapports" / "securegate.db")
        except Exception as erreur:
            print("ATTENTION : événement Docker non enregistré (%s)" % erreur)
    return resultat.returncode


if __name__ == "__main__":
    sys.exit(main())
