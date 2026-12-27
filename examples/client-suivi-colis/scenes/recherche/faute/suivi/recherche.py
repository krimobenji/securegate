"""Recherche de colis pour le service client."""
from contextlib import closing

from suivi import depot


def par_ville(chemin, ville):
    with closing(depot.connexion(chemin)) as base:
        lignes = base.execute("SELECT reference FROM colis WHERE ville = '" + ville + "'").fetchall()
    return [ligne["reference"] for ligne in lignes]
