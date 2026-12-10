"""Petit panier d'achat : exemple de projet sain pour SecureGate."""
import os
import sqlite3


def total(lignes):
    """Somme prix * quantité d'une liste de (prix, quantité)."""
    return round(sum(prix * quantite for prix, quantite in lignes), 2)


def chercher_produit(connexion, nom):
    """Requête paramétrée : aucune injection SQL possible."""
    curseur = connexion.execute("SELECT nom, prix FROM produits WHERE nom = ?", (nom,))
    return curseur.fetchone()


def cle_api():
    """La clé vient de l'environnement, jamais du code."""
    return os.environ.get("BOUTIQUE_API_KEY", "")


def base_de_test():
    connexion = sqlite3.connect(":memory:")
    connexion.execute("CREATE TABLE produits (nom TEXT, prix REAL)")
    connexion.execute("INSERT INTO produits VALUES ('stylo', 1.5)")
    return connexion
