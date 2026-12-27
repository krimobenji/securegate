"""Tableau de bord SecureGate : page web locale qui lit le journal des contrôles."""
import csv
import hmac
import io
import json
import os
from collections import Counter
from datetime import datetime, timedelta
from itertools import cycle, islice

from flask import Flask, Response, abort, jsonify, render_template, request, url_for

from dashboard import central
from pipeline import journal
from security import owasp

HOTE = "127.0.0.1"  # le tableau de bord n'est accessible que depuis cet ordinateur
PORT = 8080
LIMITE_PAR_DEFAUT = 50
LIMITE_MAX = 500
RAFRAICHISSEMENT_S = 2  # la page se met à jour toute seule (static/direct.js), sans rechargement visible
JOURS_GRAPHIQUE = 14
LIMITE_EXPORT = 5000
LIMITE_ANALYSE = 5000
TOP = 8
CORPS_MAX = 1_000_000
ROUTES_SANS_MOT_DE_PASSE = ("/api/ingest", "/api/ping")  # protégées par jeton, pas par mot de passe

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
LIBELLES_ETAPES = {"ok": "Réussie", "echec": "Échec", "env": "Environnement", "non_execute": "Non exécutée"}
CLASSES_ETAPES = {"ok": "ok", "echec": "ko", "env": "ko", "non_execute": "warn"}
ORIGINES = {"pre-commit": "Commit", "pre-push": "Push", "docker": "Docker", "ci": "CI", "serveur": "Serveur", "manuel": "Manuel", "demo": "Démo"}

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
REQUETE_ANALYSE = """
SELECT date, source, auteur, branche, verdict, etapes FROM evenements
WHERE (:origine = '' OR source = :origine) AND (:projet = '' OR projet = :projet)
ORDER BY id DESC LIMIT :n
"""
REQUETE_DETAIL = "SELECT * FROM evenements WHERE id = :id"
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
        "branche": ligne["branche"] or "", "auteur": ligne["auteur"] or "", "emetteur": ligne["emetteur"] or "",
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


def detail(chemin_base, identifiant):
    with journal.connexion(chemin_base) as base:
        ligne = base.execute(REQUETE_DETAIL, {"id": identifiant}).fetchone()
    if ligne is None:
        return None
    fiche = preparer(ligne)
    etapes = json.loads(ligne["etapes"])
    for etape in etapes:
        for c in etape["constats"] + etape.get("avertissements", []):
            c["owasp_libelle"] = owasp.libelle(c.get("owasp", ""))
        etape["libelle"] = LIBELLES_ETAPES.get(etape["statut"], etape["statut"])
        etape["classe"] = CLASSES_ETAPES.get(etape["statut"], "warn")
        if etape.get("non_applicable"):
            etape["libelle"], etape["classe"] = "Non applicable", "warn"
    fiche.update(
        fichiers=json.loads(ligne["fichiers"]), options=json.loads(ligne["options"]), etapes=etapes,
        trace=ligne["trace"] or "", detail=ligne["detail"] or "", etape_bloquante=ligne["etape_bloquante"] or "",
        source=ligne["source"], date_iso=ligne["date"], machine=ligne["machine"] or "")
    return fiche


def classement(compteur, total_max=None):
    """Transforme un Counter en lignes avec une largeur de barre (0-100)."""
    lignes = compteur.most_common(TOP)
    maximum = total_max or (lignes[0][1] if lignes else 1)
    return [{"nom": nom, "nombre": nombre, "largeur": round(100.0 * nombre / maximum, 1)} for nom, nombre in lignes]


def tableau_par(cle, lignes):
    """Une ligne par auteur ou par branche : total, refusés, taux de refus."""
    totaux, refuses = Counter(), Counter()
    for ligne in lignes:
        nom = ligne[cle] or "Inconnu"
        totaux[nom] += 1
        if categorie(ligne["verdict"]) == "refuse":
            refuses[nom] += 1
    resultat = [{"nom": nom, "total": total, "refuses": refuses[nom],
                 "taux": round(100.0 * refuses[nom] / total, 1)} for nom, total in totaux.items()]
    return sorted(resultat, key=lambda r: (-r["total"], r["nom"]))[:TOP]


def analyse(chemin_base, filtres, aujourdhui=None):
    with journal.connexion(chemin_base) as base:
        lignes = base.execute(REQUETE_ANALYSE, {"origine": filtres["origine"], "projet": filtres["projet"],
                                                "n": LIMITE_ANALYSE}).fetchall()
    fin = (aujourdhui or datetime.now()).date()
    jours = [fin - timedelta(days=i) for i in range(JOURS_GRAPHIQUE - 1, -1, -1)]
    par_jour = {jour.isoformat(): {"accepte": 0, "refuse": 0, "sans_controle": 0} for jour in jours}
    regles, etapes_bloquantes = Counter(), Counter()
    for ligne in lignes:
        jour = ligne["date"][:10]
        if jour in par_jour:
            par_jour[jour][categorie(ligne["verdict"])] += 1
        if categorie(ligne["verdict"]) != "refuse":
            continue
        for etape in json.loads(ligne["etapes"]):
            if etape["statut"] in ("echec", "env"):
                etapes_bloquantes[etape["nom"]] += 1
                for c in etape["constats"]:
                    regles["%s · %s" % (etape["nom"], c["regle"])] += 1
    maximum = max([sum(v.values()) for v in par_jour.values()] or [1]) or 1
    colonnes = []
    for i, jour in enumerate(jours):
        valeurs = par_jour[jour.isoformat()]
        y = 100.0
        segments = []
        for cat, classe in (("accepte", "ok"), ("refuse", "ko"), ("sans_controle", "warn")):
            hauteur = 100.0 * valeurs[cat] / maximum
            y -= hauteur
            if hauteur > 0:
                segments.append({"classe": classe, "y": round(y, 2), "hauteur": round(hauteur, 2)})
        colonnes.append({"x": i * 40 + 6, "etiquette": jour.strftime("%d/%m"), "total": sum(valeurs.values()),
                         "titre": "%s : %d acceptés, %d refusés, %d sans contrôle" % (
                             jour.strftime("%d/%m"), valeurs["accepte"], valeurs["refuse"], valeurs["sans_controle"]),
                         "segments": segments})
    return {"colonnes": colonnes, "regles": classement(regles), "etapes": classement(etapes_bloquantes),
            "auteurs": tableau_par("auteur", lignes), "branches": tableau_par("branche", lignes),
            "analyses": len(lignes)}


def couverture_owasp(chemin_base, filtres):
    """Les 10 catégories OWASP : niveau de couverture de SecureGate, et alertes réellement rencontrées."""
    with journal.connexion(chemin_base) as base:
        lignes = base.execute(REQUETE_ANALYSE, {"origine": filtres["origine"], "projet": filtres["projet"],
                                                "n": LIMITE_ANALYSE}).fetchall()
    bloquantes, avertissements = Counter(), Counter()
    for ligne in lignes:
        for etape in json.loads(ligne["etapes"]):
            for c in etape.get("constats", []):
                if c.get("owasp") in owasp.CATEGORIES:
                    bloquantes[c["owasp"]] += 1
            for c in etape.get("avertissements", []):
                if c.get("owasp") in owasp.CATEGORIES:
                    avertissements[c["owasp"]] += 1
    resultat = []
    for code, fiche in owasp.CATEGORIES.items():
        resultat.append({"code": code, "titre": owasp.libelle(code), "nom": fiche["nom"],
                         "couverture": owasp.LIBELLES_COUVERTURE[fiche["couverture"]],
                         "classe": {"couverte": "ok", "partielle": "warn", "documentaire": "warn"}[fiche["couverture"]],
                         "detecte": fiche["detecte"], "limite": fiche["limite"],
                         "bloquantes": bloquantes[code], "avertissements": avertissements[code]})
    return {"categories": resultat, "analyses": len(lignes),
            "couvertes": sum(1 for c in owasp.CATEGORIES.values() if c["couverture"] == "couverte")}


def cellule_csv(valeur):
    """Empêche l'exécution de formules quand le CSV est ouvert dans Excel (injection CSV)."""
    texte = "" if valeur is None else str(valeur)
    return "'" + texte if texte[:1] in ("=", "+", "-", "@", "\t", "\r") else texte


def exporter_csv(lignes):
    sortie = io.StringIO()
    ecrivain = csv.writer(sortie, delimiter=";")
    ecrivain.writerow(["N°", "Date", "Origine", "Projet", "Branche", "Auteur", "Commit", "Message", "Résultat",
                       "Code", "Problème détecté", "Durée (s)"])
    for l in lignes:
        ecrivain.writerow([cellule_csv(v) for v in (l["id"], l["date"], l["origine"], l["projet"], l["branche"],
                                                    l["auteur"], l["commit"], l["message"], l["verdict"], l["code"],
                                                    l["probleme"], l["duree"])])
    return "\ufeff" + sortie.getvalue()  # BOM : Excel lit correctement les accents


def create_app(db_path=None, demo=False, mot_de_passe=None):
    application = Flask(__name__)
    application.config["MAX_CONTENT_LENGTH"] = CORPS_MAX
    mot_de_passe = mot_de_passe or os.environ.get("SECUREGATE_MOT_DE_PASSE") or None
    chemin_base = db_path or journal.BASE_PAR_DEFAUT

    @application.before_request
    def controle_acces():
        """Si un mot de passe est défini, toutes les pages (sauf l'envoi des machines) le demandent."""
        if not mot_de_passe or request.path in ROUTES_SANS_MOT_DE_PASSE:
            return None
        saisi = request.authorization
        if saisi and saisi.username == "chef" and saisi.password and hmac.compare_digest(
                saisi.password.encode("utf-8"), mot_de_passe.encode("utf-8")):
            return None
        return Response("Authentification requise (utilisateur : chef).", 401,
                        {"WWW-Authenticate": 'Basic realm="SecureGate"'})

    @application.after_request
    def entetes_de_securite(reponse):
        reponse.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'")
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
            lien_reprise=url_for("accueil", **parametres), page="evenements")

    @application.context_processor
    def contexte_commun():
        return {"demo": demo, "delai": RAFRAICHISSEMENT_S, "en_direct": request.args.get("auto") != "0"}

    @application.get("/evenement/<int:identifiant>")
    def page_evenement(identifiant):
        fiche = detail(chemin_base, identifiant)
        if fiche is None:
            abort(404)
        return render_template("evenement.html", e=fiche, page="evenements")

    @application.get("/analyse")
    def page_analyse():
        filtres = lire_filtres(request.args)
        return render_template("analyse.html", filtres=filtres, a=analyse(chemin_base, filtres),
                               stats=statistiques(chemin_base, filtres), projets=projets(chemin_base),
                               origines=ORIGINES, page="analyse")

    @application.get("/owasp")
    def page_owasp():
        filtres = lire_filtres(request.args)
        return render_template("owasp.html", filtres=filtres, o=couverture_owasp(chemin_base, filtres),
                               projets=projets(chemin_base), origines=ORIGINES, annee=owasp.ANNEE, page="owasp")

    @application.get("/rapport")
    def page_rapport():
        filtres = lire_filtres(request.args)
        a_traiter = dict(filtres, verdict="", n=LIMITE_MAX)
        lignes = [l for l in evenements(chemin_base, a_traiter) if l["classe"] != "ok"]
        return render_template("rapport.html", filtres=filtres, a=analyse(chemin_base, filtres),
                               stats=statistiques(chemin_base, filtres), lignes=lignes,
                               origines=ORIGINES, maintenant=datetime.now().strftime("%d/%m/%Y %H:%M"), page="rapport")

    @application.get("/export.csv")
    def export_csv():
        filtres = dict(lire_filtres(request.args), n=LIMITE_EXPORT)
        nom = "securegate-%s.csv" % datetime.now().strftime("%Y%m%d-%H%M")
        return Response(exporter_csv(evenements(chemin_base, filtres)), mimetype="text/csv; charset=utf-8",
                        headers={"Content-Disposition": "attachment; filename=" + nom})

    @application.get("/machines")
    def page_machines():
        return render_template("machines.html", machines=central.machines(chemin_base), silence=central.SILENCE_JOURS,
                               page="machines")

    @application.get("/api/ping")
    def api_ping():
        jeton = central.authentifier(chemin_base, request.headers.get("Authorization"))
        if jeton is None:
            return jsonify(erreur="jeton invalide ou révoqué"), 401
        return jsonify(ok=True, nom=jeton["nom"])

    @application.post("/api/ingest")
    def api_ingest():
        jeton = central.authentifier(chemin_base, request.headers.get("Authorization"))
        if jeton is None:
            return jsonify(erreur="jeton invalide ou révoqué"), 401
        corps = request.get_json(silent=True)
        if not isinstance(corps, dict) or not isinstance(corps.get("evenements"), list):
            return jsonify(erreur='format attendu : {"evenements": [...]}'), 400
        if len(corps["evenements"]) > central.LOT_MAX:
            return jsonify(erreur="trop d'événements (maximum %d par envoi)" % central.LOT_MAX), 400
        return jsonify(central.traiter_lot(chemin_base, jeton["nom"], corps["evenements"]))

    @application.get("/api/stats")
    def api_stats():
        return jsonify(statistiques(chemin_base, lire_filtres(request.args)))

    @application.get("/api/evenements")
    def api_evenements():
        return jsonify(evenements(chemin_base, lire_filtres(request.args)))

    return application
