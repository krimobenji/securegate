"""Boutique en ligne AVEC UNE FAILLE PAR CATÉGORIE OWASP : exemple pédagogique, ne jamais copier ce code."""
import hashlib
import logging
import os
import pickle
import random
import sqlite3
import traceback

import requests
from flask import Flask, redirect, request, send_file

app = Flask(__name__)
logger = logging.getLogger(__name__)
app.config["SECRET_KEY"] = "dev-key-123456"  # A02 : clé secrète écrite dans le code


@app.route("/admin/supprimer")  # A01 : route d'administration sans contrôle d'accès
def supprimer():
    os.remove(request.args.get("fichier"))  # A01 : chemin de fichier fourni par l'utilisateur
    return "supprimé"


@app.route("/suite")
def suite():
    return redirect(request.args.get("next"))  # A01 : redirection ouverte


def produit(nom):
    connexion = sqlite3.connect("boutique.db")
    return connexion.execute("SELECT * FROM produits WHERE nom = '" + nom + "'").fetchall()  # A05 : injection SQL


def hacher(password):
    return hashlib.md5(password.encode()).hexdigest()  # A04 : hachage faible


def jeton():
    token = random.randint(0, 999999)  # A04 : aléatoire prévisible pour un secret
    return token


def telecharger(url):
    return requests.get(url, verify=False, timeout=5).text  # A04 : certificat TLS non vérifié


def connexion(password):
    if password == "admin123":  # A07 : mot de passe par défaut dans le code
        return True
    return False


def charger(octets):
    return pickle.loads(octets)  # A08 : désérialisation dangereuse


def journaliser(utilisateur, password):
    logger.info("connexion de %s", utilisateur, password)  # A09 : secret écrit dans le journal


@app.route("/erreur")
def erreur():
    try:
        return str(int(request.args.get("n")))
    except Exception:
        return traceback.format_exc(), 500  # A10 : détail technique renvoyé à l'utilisateur


if __name__ == "__main__":
    app.run(debug=True)  # A02 : mode debug actif
