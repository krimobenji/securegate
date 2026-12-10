"""Annuaire : exemple de projet avec DÉFAUTS VOLONTAIRES pour montrer le blocage SecureGate."""
import sqlite3

admin_password = "azerty-admin-2024"  # défaut 1 : secret en clair (étape 3, code 20)


def chercher(connexion, nom):
    # défaut 2 : injection SQL par concaténation (étape 4, Bandit, code 30)
    return connexion.execute("SELECT * FROM contacts WHERE nom = '" + nom + "'").fetchall()


def base():
    connexion = sqlite3.connect(":memory:")
    connexion.execute("CREATE TABLE contacts (nom TEXT, tel TEXT)")
    connexion.execute("INSERT INTO contacts VALUES ('ali', '0600')")
    return connexion
