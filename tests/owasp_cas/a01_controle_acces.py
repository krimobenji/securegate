"""Cas de test des règles A01."""
import os

from flask import Flask, redirect, request, send_file, url_for
from flask_login import login_required
from werkzeug.utils import secure_filename

app = Flask(__name__)


# ruleid: securegate-owasp-a01-route-sensible-sans-authentification
@app.route("/admin/supprimer")
def supprimer():
    return "ok"


# ok: securegate-owasp-a01-route-sensible-sans-authentification
@app.route("/admin/utilisateurs")
@login_required
def utilisateurs():
    return "ok"


# ok: securegate-owasp-a01-route-sensible-sans-authentification
@app.route("/accueil")
def accueil():
    return "ok"


# ruleid: securegate-owasp-a01-objet-par-identifiant
@app.route("/commande/<int:commande_id>")
def commande(commande_id):
    return str(commande_id)


# ok: securegate-owasp-a01-objet-par-identifiant
@app.route("/profil/<int:user_id>")
@login_required
def profil(user_id):
    return str(user_id)


@app.route("/fichier")
def fichier():
    nom = request.args.get("nom")
    # ruleid: securegate-owasp-a01-chemin-fichier-fourni-par-utilisateur
    envoyer = send_file(os.path.join("docs", nom))
    # ok: securegate-owasp-a01-chemin-fichier-fourni-par-utilisateur
    sur = send_file(os.path.join("docs", secure_filename(nom)))
    return envoyer, sur


@app.route("/suite")
def suite():
    cible = request.args.get("next")
    # ruleid: securegate-owasp-a01-redirection-ouverte
    r = redirect(cible)
    # ok: securegate-owasp-a01-redirection-ouverte
    s = redirect(url_for("accueil"))
    return r, s
