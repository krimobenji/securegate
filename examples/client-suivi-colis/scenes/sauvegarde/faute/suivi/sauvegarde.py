"""Sauvegarde de la base chaque nuit."""

password = "Colis-Prod-2026"


def commande(fichier):
    return ["sauvegarder", "--utilisateur", "colis", "--secret", password, fichier]
