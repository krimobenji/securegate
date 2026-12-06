"""Tableau de bord SecureGate : page web locale qui lit le journal des contrôles."""
import json
from datetime import datetime
from itertools import cycle, islice

from flask import Flask, abort, jsonify, render_template, request, url_for

from pipeline import journal

HOTE = "127.0.0.1"  # le tableau de bord n'est accessible que depuis cet ordinateur
PORT = 8080
LIMITE_PAR_DEFAUT = 50
LIMITE_MAX = 500
RAFRAICHISSEMENT_S = 10

CATEGORIES = {
    "accepte": ("AUTORISEE", "PARTIEL"),
    "refuse": ("BLOQUEE", "ENVIRONNEMENT"),
    "sans_controle": ("NON_CONTROLE",),
}
LIBELLES_CATEGORIES = {"accepte": "Acceptés", "refuse": "Refusés", "sans_controle": "Sans contrôle"}
LIBELLES_VERDICTS = {
    "AUTORISEE": "Accepté", "PARTIEL": "Accepté (contrôle rapide)", "BLOQUEE": "Refusé",
    "ENVIRONNEMENT": "Refusé (environnement)", "NON_CONTROLE": "Sans contrôle",
}
CLASSES = {"AUTORISEE": "ok", "PARTIEL": "ok", "BLOQUEE": "ko", "ENVIRONNEMENT": "ko", "NON_CONTROLE": "warn"}
ORIGINES = {"pre-commit": "Commit", "pre-push": "Push", "docker": "Docker", "manuel": "Manuel", "demo": "Démo"}

REQUETE_LISTE = """
SELECT * FROM evenements
WHERE (:origine = '' OR source = :origine)
  AND (:projet = '' OR projet = :projet)
  AND verdict IN (:v1, :v2, :v3, :v4, :v5)
ORDER BY id DESC LIMIT :n
"""
REQUETE_STATS = """
SELECT source, verdict, COUNT(*) AS nombre FROM evenements
WHERE (:origine = '' OR source = :origine) AND (:projet = '' OR projet = :projet)
GROUP BY source, verdict
"""
TOUS_LES_VERDICTS = tuple(v for verdicts in CATEGORIES.values() for v in verdicts)


def lire_filtres(args):
    origine = args.get("origine", "")
    verdict = args.get("verdict", "")
    projet = args.get("projet", "")
    if origine and origine not in journal.SOURCES:
        abort(400, "origine inconnue : " + ", ".join(journal.SOURCES))
    if verdict and verdict not in CATEGORIES:
        abort(400, "verdict inconnu : " + ", ".join(CATEGORIES))
    try:
        n = int(args.get("n", LIMITE_PAR_DEFAUT))
    except ValueError:
        abort(400, "n doit être un nombre")
    return {"origine": origine, "verdict": verdict, "projet": projet, "n": max(1, min(n, LIMITE_MAX))}


def parametres_liste(filtres):
    verdicts = CATEGORIES[filtres["verdict"]] if filtres["verdict"] else TOUS_LES_VERDICTS
    cinq = list(islice(cycle(verdicts), 5))  # la requête attend toujours 5 valeurs
    return {"origine": filtres["origine"], "projet": filtres["projet"], "n": filtres["n"],
            "v1": cinq[0], "v2": cinq[1], "v3": cinq[2], "v4": cinq[3], "v5": cinq[4]}


def categorie(verdict):
    for nom, verdicts in CATEGORIES.items():
        if verdict in verdicts:
            return nom
    return "sans_controle"


def statistiques(chemin_base, filtres):
    with journal.connexion(chemin_base) as base:
        lignes = base.execute(REQUETE_STATS, {"origine": filtres["origine"], "projet": filtres["projet"]}).fetchall()
    total = {"accepte": 0, "refuse": 0, "sans_controle": 0}
    par_origine = {}
    for ligne in lignes:
        cat = categorie(ligne["verdict"])
        total[cat] += ligne["nombre"]
        origine = par_origine.setdefault(ligne["source"], {"accepte": 0, "refuse": 0, "sans_controle": 0})
        origine[cat] += ligne["nombre"]
    controles = total["accepte"] + total["refuse"]
    maximum = max([sum(o.values()) for o in par_origine.values()] or [1])
    barres = []
    for source in journal.SOURCES:
        if source not in par_origine:
            continue
        valeurs = par_origine[source]
        somme = sum(valeurs.values())
        echelle = 100.0 * somme / maximum
        position = 0.0
        segments = []
        for cat, classe in (("accepte", "ok"), ("refuse", "ko"), ("sans_controle", "warn")):
            largeur = echelle * valeurs[cat] / somme
            segments.append({"classe": classe, "x": round(position, 2), "largeur": round(largeur, 2)})
            position += largeur
        barres.append({"origine": ORIGINES[source], "total": somme, "segments": segments, **valeurs})
    return {
        "total": sum(total.values()), "acceptes": total["accepte"], "refuses": total["refuse"],
        "sans_controle": total["sans_controle"],
        "taux_refus": round(100.0 * total["refuse"] / controles, 1) if controles else 0.0,
        "par_origine": barres,
    }


def resume_probleme(ligne):
    if ligne["verdict"] == "NON_CONTROLE":
        return ligne["detail"] or "Commit sans contrôle"
    for etape in json.loads(ligne["etapes"]):
        if etape["statut"] in ("echec", "env"):
            if not etape["constats"]:
                return etape["nom"]
            premier = etape["constats"][0]
            emplacement = premier["fichier"] + (":%d" % premier["ligne"] if premier["ligne"] else "")
            autres = len(etape["constats"]) - 1
            return "%s : %s, règle %s%s" % (etape["nom"], emplacement, premier["regle"],
                                           " (+%d autre%s)" % (autres, "s" if autres > 1 else "") if autres else "")
    return ""


def preparer(ligne):
    return {
        "id": ligne["id"], "date": datetime.fromisoformat(ligne["date"]).strftime("%d/%m/%Y %H:%M:%S"),
        "origine": ORIGINES.get(ligne["source"], ligne["source"]), "projet": ligne["projet"],
        "branche": ligne["branche"] or "", "auteur": ligne["auteur"] or "",
        "commit": ligne["commit_hash"] or "", "message": ligne["message"] or "",
        "verdict": LIBELLES_VERDICTS.get(ligne["verdict"], ligne["verdict"]),
        "classe": CLASSES.get(ligne["verdict"], "warn"), "code": "" if ligne["code"] is None else ligne["code"],
        "probleme": resume_probleme(ligne), "duree": ligne["duree_s"],
    }


def evenements(chemin_base, filtres):
    with journal.connexion(chemin_base) as base:
        return [preparer(ligne) for ligne in base.execute(REQUETE_LISTE, parametres_liste(filtres)).fetchall()]


def projets(chemin_base):
    with journal.connexion(chemin_base) as base:
        return [ligne["projet"] for ligne in base.execute("SELECT DISTINCT projet FROM evenements ORDER BY projet")]


def create_app(db_path=None):
    application = Flask(__name__)
    chemin_base = db_path or journal.BASE_PAR_DEFAUT

    @application.after_request
    def entetes_de_securite(reponse):
        reponse.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'")
        reponse.headers["X-Content-Type-Options"] = "nosniff"
        reponse.headers["Cache-Control"] = "no-store"
        return reponse

    @application.get("/")
    def accueil():
        filtres = lire_filtres(request.args)
        rafraichir = request.args.get("auto") != "0"
        parametres = {cle: valeur for cle, valeur in filtres.items() if valeur and cle != "n"}
        if filtres["n"] != LIMITE_PAR_DEFAUT:
            parametres["n"] = filtres["n"]
        return render_template(
            "index.html", filtres=filtres, stats=statistiques(chemin_base, filtres),
            lignes=evenements(chemin_base, filtres), projets=projets(chemin_base),
            origines=ORIGINES, categories=LIBELLES_CATEGORIES, rafraichir=rafraichir,
            delai=RAFRAICHISSEMENT_S, heure=datetime.now().strftime("%H:%M:%S"),
            lien_pause=url_for("accueil", auto=0, **parametres),
            lien_reprise=url_for("accueil", **parametres))

    @application.get("/api/stats")
    def api_stats():
        return jsonify(statistiques(chemin_base, lire_filtres(request.args)))

    @application.get("/api/evenements")
    def api_evenements():
        return jsonify(evenements(chemin_base, lire_filtres(request.args)))

    return application
