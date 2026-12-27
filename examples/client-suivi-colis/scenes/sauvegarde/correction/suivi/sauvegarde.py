"""Sauvegarde de la base chaque nuit."""
import os


def commande(fichier):
    return ["sauvegarder", "--utilisateur", "colis", "--secret", os.environ["SUIVI_COLIS_SAUVEGARDE"], fichier]
