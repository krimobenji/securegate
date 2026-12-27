#!/usr/bin/env python3
"""Journal SecureGate : mémorise chaque contrôle (commit, push, Docker...) dans une base SQLite."""
import argparse
import json
import os
import sqlite3
import socket
import subprocess
import sys
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
# SECUREGATE_RAPPORTS permet de ranger le journal et les traces ailleurs (simulation : un journal par développeur)
DOSSIER_RAPPORTS = Path(os.environ.get("SECUREGATE_RAPPORTS") or RACINE / "rapports").resolve()
BASE_PAR_DEFAUT = DOSSIER_RAPPORTS / "securegate.db"
SOURCES = ("manuel", "pre-commit", "pre-push", "docker", "ci", "serveur", "demo")
VERDICTS = ("AUTORISEE", "PARTIEL", "BLOQUEE", "ENVIRONNEMENT", "NON_CONTROLE")
MARQUEUR = "##SECUREGATE-EVENT## "  # ligne émise par le conteneur, lue par scripts/docker_pipeline.py
FENETRE_LIAISON = timedelta(minutes=30)
DETAIL_MAX = 1500
FICHIERS_MAX = 200

SCHEMA = """
CREATE TABLE IF NOT EXISTS evenements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    date TEXT NOT NULL,
    source TEXT NOT NULL,
    projet TEXT NOT NULL,
    branche TEXT,
    auteur TEXT,
    commit_hash TEXT,
    message TEXT,
    fichiers TEXT NOT NULL DEFAULT '[]',
    verdict TEXT NOT NULL,
    code INTEGER,
    etape_bloquante TEXT,
    duree_s REAL,
    options TEXT NOT NULL DEFAULT '{}',
    etapes TEXT NOT NULL DEFAULT '[]',
    trace TEXT,
    detail TEXT,
    uid TEXT,
    machine TEXT,
    emetteur TEXT,
    recu_le TEXT,
    envoye INTEGER NOT NULL DEFAULT 1
)
"""

# Colonnes du mode multi-machines : un journal créé avant cette version est complété automatiquement.
MIGRATIONS = {
    "uid": "ALTER TABLE evenements ADD COLUMN uid TEXT",
    "machine": "ALTER TABLE evenements ADD COLUMN machine TEXT",
    "emetteur": "ALTER TABLE evenements ADD COLUMN emetteur TEXT",
    "recu_le": "ALTER TABLE evenements ADD COLUMN recu_le TEXT",
    "envoye": "ALTER TABLE evenements ADD COLUMN envoye INTEGER NOT NULL DEFAULT 1",
}


def migrer(base):
    """Ajoute les colonnes manquantes. Les anciens événements ne sont pas envoyés au serveur (envoye = 1)."""
    existantes = {ligne["name"] for ligne in base.execute("PRAGMA table_info(evenements)")}
    for colonne, requete in MIGRATIONS.items():
        if colonne not in existantes:
            base.execute(requete)
    base.execute("UPDATE evenements SET uid = lower(hex(randomblob(16))) WHERE uid IS NULL")
    base.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_evenements_uid ON evenements(uid)")


@contextmanager
def connexion(chemin):
    """Ouvre le journal, valide les écritures à la sortie du bloc, puis ferme la connexion."""
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    base = sqlite3.connect(str(chemin))
    try:
        base.row_factory = sqlite3.Row
        base.execute(SCHEMA)
        migrer(base)
        with base:
            yield base
    finally:
        base.close()


def git_sortie(racine, *args):
    """Sortie d'une commande Git, ou None si elle échoue (pas de dépôt, pas de commit...)."""
    try:
        r = subprocess.run(["git", *args], cwd=racine, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    sortie = r.stdout.strip()
    return sortie if r.returncode == 0 and sortie else None


def contexte_git(racine):
    return {
        # symbolic-ref connaît la branche même avant le tout premier commit ; rev-parse sert quand HEAD est détachée
        "branche": git_sortie(racine, "symbolic-ref", "--short", "HEAD") or git_sortie(racine, "rev-parse", "--abbrev-ref", "HEAD"),
        "auteur": git_sortie(racine, "config", "user.name"),
        "commit": git_sortie(racine, "rev-parse", "--short", "HEAD"),
        "message": git_sortie(racine, "log", "-1", "--format=%s"),
    }


def fichiers_indexes(racine):
    sortie = git_sortie(racine, "diff", "--cached", "--name-only")
    return sortie.splitlines()[:FICHIERS_MAX] if sortie else []


def maintenant():
    return datetime.now().isoformat(timespec="seconds")


def construire_evenement(source, racine, debut, code, bilan, trace, projet=None):
    """Transforme le bilan d'une exécution de la chaîne en un événement à enregistrer."""
    contexte = contexte_git(racine)
    etapes = []
    for e in bilan["etapes"]:
        etape = {"num": e["num"], "nom": e["nom"], "statut": e["statut"], "code": e["code"],
                 "duree_s": e["duree_s"], "constats": e["constats"]}
        if e["statut"] in ("echec", "env"):
            etape["detail"] = e["detail"][-DETAIL_MAX:]
        if e.get("avertissements"):  # alertes qui n'ont pas bloqué (OWASP de gravité moyenne) : le chef doit pouvoir les voir
            etape["avertissements"] = e["avertissements"]
        if e.get("non_applicable"):  # étape ignorée (ex. aucun test configuré) : le tableau de bord doit le montrer
            etape["non_applicable"] = True
            etape["detail"] = e["detail"][-DETAIL_MAX:]
        etapes.append(etape)
    est_commit_futur = source == "pre-commit"  # le commit n'existe pas encore : post-commit le liera
    return {
        "date": debut.isoformat(timespec="seconds"),
        "source": source,
        "projet": projet or Path(racine).name,
        "branche": contexte["branche"],
        "auteur": contexte["auteur"],
        "commit_hash": None if est_commit_futur else contexte["commit"],
        "message": None if est_commit_futur else contexte["message"],
        "fichiers": fichiers_indexes(racine) if est_commit_futur else [],
        "verdict": bilan["verdict"],
        "code": code,
        "etape_bloquante": bilan["echecs"][0] if bilan["echecs"] else None,
        "duree_s": round(sum(e["duree_s"] for e in bilan["etapes"]), 2),
        "options": bilan["options"],
        "etapes": etapes,
        "trace": str(trace),
        "detail": None,
    }


def enregistrer(chemin_base, evenement):
    """Ajoute un événement au journal. Retourne son numéro.

    Un événement neuf reçoit un identifiant unique (uid) et est marqué « à envoyer » au serveur central
    (envoye = 0), sauf les événements de démonstration qui restent locaux.
    """
    a_envoyer = evenement.get("envoye", 1 if evenement["source"] == "demo" else 0)
    with connexion(chemin_base) as base:
        curseur = base.execute(
            "INSERT INTO evenements (date, source, projet, branche, auteur, commit_hash, message, fichiers,"
            " verdict, code, etape_bloquante, duree_s, options, etapes, trace, detail,"
            " uid, machine, emetteur, recu_le, envoye)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (evenement["date"], evenement["source"], evenement["projet"], evenement["branche"],
             evenement["auteur"], evenement["commit_hash"], evenement["message"],
             json.dumps(evenement["fichiers"], ensure_ascii=False), evenement["verdict"], evenement["code"],
             evenement["etape_bloquante"], evenement["duree_s"],
             json.dumps(evenement["options"], ensure_ascii=False),
             json.dumps(evenement["etapes"], ensure_ascii=False), evenement["trace"], evenement["detail"],
             evenement.get("uid") or uuid.uuid4().hex, evenement.get("machine") or socket.gethostname(),
             evenement.get("emetteur"), evenement.get("recu_le"), a_envoyer))
        return curseur.lastrowid


def lier_commit(chemin_base, racine, maintenant_iso=None, projet=None):
    """Appelée par le hook post-commit : relie le commit créé au contrôle qui l'a autorisé.

    Si aucun contrôle ne l'a précédé, le commit a échappé au hook pre-commit
    (git commit --no-verify) ou a été réécrit (amend, rebase) : on le signale.
    """
    contexte = contexte_git(racine)
    if not contexte["commit"]:
        return None
    projet = projet or Path(racine).name
    maintenant_iso = maintenant_iso or maintenant()
    seuil = (datetime.fromisoformat(maintenant_iso) - FENETRE_LIAISON).isoformat(timespec="seconds")
    with connexion(chemin_base) as base:
        ligne = base.execute(
            "SELECT id FROM evenements WHERE source = 'pre-commit' AND commit_hash IS NULL AND code = 0"
            " AND branche IS ? AND projet = ? AND date >= ? ORDER BY id DESC LIMIT 1",
            (contexte["branche"], projet, seuil)).fetchone()
        if ligne:
            base.execute("UPDATE evenements SET commit_hash = ?, message = ?, envoye = 0 WHERE id = ?",
                         (contexte["commit"], contexte["message"], ligne["id"]))
            return ligne["id"]
    action = git_sortie(racine, "reflog", "-1", "--format=%gs") or ""
    reecriture = any(mot in action for mot in ("amend", "rebase", "cherry-pick", "reset", "revert"))
    detail = ("Commit réécrit (%s) : le contrôle n'a pas été relancé." % action.split(":")[0]
              if reecriture else
              "Commit créé sans contrôle : le hook pre-commit n'a pas tourné (git commit --no-verify).")
    return enregistrer(chemin_base, {
        "date": maintenant_iso, "source": "pre-commit", "projet": projet,
        "branche": contexte["branche"], "auteur": contexte["auteur"], "commit_hash": contexte["commit"],
        "message": contexte["message"], "fichiers": [], "verdict": "NON_CONTROLE", "code": None,
        "etape_bloquante": None, "duree_s": 0.0, "options": {}, "etapes": [], "trace": None,
        "detail": detail})


def lister(chemin_base, limite=20):
    with connexion(chemin_base) as base:
        return base.execute("SELECT * FROM evenements ORDER BY id DESC LIMIT ?", (limite,)).fetchall()


def afficher(lignes):
    if not lignes:
        print("Journal vide : aucun contrôle enregistré pour l'instant.")
        return
    print("%4s  %-19s  %-10s  %-13s  %4s  %-14s  %s" % ("N°", "Date", "Origine", "Verdict", "Code", "Branche", "Détail"))
    for ligne in lignes:
        fichiers = json.loads(ligne["fichiers"])
        detail = ligne["message"] or ("%d fichier(s)" % len(fichiers) if fichiers else "")
        if ligne["etape_bloquante"]:
            detail = ("%s ; bloqué à %s" % (detail, ligne["etape_bloquante"])).strip(" ;")
        print("%4d  %-19s  %-10s  %-13s  %4s  %-14s  %s" % (
            ligne["id"], ligne["date"].replace("T", " "), ligne["source"], ligne["verdict"],
            "" if ligne["code"] is None else ligne["code"], (ligne["branche"] or "")[:14], detail))


def main(argv=None):
    analyseur = argparse.ArgumentParser(description="Journal des contrôles SecureGate.")
    sous = analyseur.add_subparsers(dest="commande", required=True)
    lien = sous.add_parser("lier-commit", help="relie le dernier commit à son contrôle (hook post-commit)")
    lien.add_argument("--cible", metavar="DOSSIER", help="projet contrôlé (par défaut : SecureGate lui-même)")
    liste = sous.add_parser("lister", help="affiche les derniers événements")
    liste.add_argument("-n", type=int, default=20, help="nombre d'événements (20 par défaut)")
    args = analyseur.parse_args(argv)
    if args.commande == "lier-commit":
        racine, nom = RACINE, None
        if args.cible:
            racine = Path(args.cible).resolve()
            try:
                try:
                    from pipeline import projet as config_projet
                except ImportError:
                    import projet as config_projet
                nom = config_projet.charger(racine)[0]["nom"]
            except Exception:  # noqa: BLE001  configuration illisible : on garde le nom du dossier
                nom = None
        lier_commit(BASE_PAR_DEFAUT, racine, projet=nom)
        # nosemgrep: securegate-owasp-a10-erreur-avalee (voulu : un commit ne doit jamais échouer à cause du réseau)
        try:  # envoi au serveur central (silencieux : un commit ne doit jamais échouer à cause du réseau)
            try:
                from pipeline import synchro
            except ImportError:
                import synchro
            synchro.envoyer(BASE_PAR_DEFAUT)
        except Exception:  # noqa: BLE001
            pass
    else:
        afficher(lister(BASE_PAR_DEFAUT, args.n))
    return 0


if __name__ == "__main__":
    sys.exit(main())
