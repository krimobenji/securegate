"""API de suivi de colis."""
import os
import traceback

from flask import Flask, jsonify, request

from suivi import depot


def creer_app(chemin_base=None):
    app = Flask(__name__)
    app.json.ensure_ascii = False
    chemin = chemin_base or os.environ.get("SUIVI_COLIS_BASE", "colis.db")
    depot.initialiser(chemin)

    @app.get("/sante")
    def sante():
        return jsonify(etat="ok")

    @app.get("/colis/<reference>")
    def suivre(reference):
        colis = depot.trouver(chemin, reference)
        if colis is None:
            return jsonify(erreur="colis inconnu"), 404
        return jsonify(reference=colis["reference"], ville=colis["ville"], etat=colis["etat"])

    @app.get("/tarif")
    def tarif():
        try:
            poids = float(request.args.get("poids"))
        except (TypeError, ValueError):
            return traceback.format_exc(), 500
        return jsonify(poids=poids, prix=30 + 5 * poids)

    return app
