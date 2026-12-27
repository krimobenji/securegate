"""Accès à la base des colis (requêtes paramétrées uniquement)."""
import sqlite3
from contextlib import closing

SCHEMA = """CREATE TABLE IF NOT EXISTS colis (
    reference TEXT PRIMARY KEY, destinataire TEXT NOT NULL, ville TEXT NOT NULL, etat TEXT NOT NULL)"""


def connexion(chemin):
    base = sqlite3.connect(chemin)
    base.row_factory = sqlite3.Row
    return base


def initialiser(chemin):
    with closing(connexion(chemin)) as base:
        base.execute(SCHEMA)
        base.commit()


def ajouter(chemin, reference, destinataire, ville, etat="enregistré"):
    with closing(connexion(chemin)) as base:
        base.execute("INSERT INTO colis VALUES (?, ?, ?, ?)", (reference, destinataire, ville, etat))
        base.commit()


def trouver(chemin, reference):
    with closing(connexion(chemin)) as base:
        ligne = base.execute("SELECT * FROM colis WHERE reference = ?", (reference,)).fetchone()
    return dict(ligne) if ligne else None
