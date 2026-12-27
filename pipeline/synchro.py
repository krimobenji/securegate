#!/usr/bin/env python3
"""Envoi des événements du journal local vers le serveur central SecureGate.

Chaque poste garde son journal local ; les événements « à envoyer » partent vers le serveur dès que
celui-ci est joignable. Une panne réseau ne bloque jamais un commit ni un push : l'événement reste en
attente et repart au contrôle suivant (ou avec « make sync »).
"""
import argparse
import getpass
import json
import os
import sys
from pathlib import Path
from urllib import error as erreurs_http
from urllib import request as http

try:
    from pipeline import journal
except ImportError:  # lancé comme script depuis un hook
    import journal

DELAI_S = 3          # un hook ne doit pas attendre longtemps un serveur absent
LOT = 100
LOTS_MAX = 5
SCHEMAS_AUTORISES = ("http://", "https://")


def chemin_config():
    return Path(os.environ.get("SECUREGATE_CONFIG") or Path.home() / ".securegate" / "client.json")


def adresse_valide(url):
    return isinstance(url, str) and url.startswith(SCHEMAS_AUTORISES) and len(url) > len("http://x")


def lire_config():
    """Variables SECUREGATE_URL / SECUREGATE_TOKEN en priorité, sinon ~/.securegate/client.json. None si absent."""
    url, jeton = os.environ.get("SECUREGATE_URL"), os.environ.get("SECUREGATE_TOKEN")
    if not (url and jeton):
        try:
            contenu = json.loads(chemin_config().read_text(encoding="utf-8"))
            url, jeton = contenu.get("url"), contenu.get("token")
        except (OSError, ValueError, AttributeError):
            return None
    if not adresse_valide(url) or not isinstance(jeton, str) or not jeton:
        return None
    return {"url": url.rstrip("/"), "token": jeton}


def ecrire_config(url, jeton):
    """Enregistre l'adresse et le jeton dans un fichier lisible par l'utilisateur seulement (600)."""
    if not adresse_valide(url):
        raise ValueError("L'adresse doit commencer par http:// ou https://")
    chemin = chemin_config()
    chemin.parent.mkdir(parents=True, exist_ok=True)
    # nosemgrep: securegate-owasp-a10-erreur-avalee (voulu : certains disques n'ont pas de droits Unix)
    try:
        os.chmod(chemin.parent, 0o700)
    except OSError:
        pass
    descripteur = os.open(str(chemin), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descripteur, "w", encoding="utf-8") as fichier:
        json.dump({"url": url.rstrip("/"), "token": jeton}, fichier)
    os.chmod(chemin, 0o600)
    return chemin


def appeler(config, chemin, charge=None, delai=DELAI_S):
    requete = http.Request(
        config["url"] + chemin, method="POST" if charge is not None else "GET",
        data=json.dumps(charge).encode("utf-8") if charge is not None else None,
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + config["token"]})
    with http.urlopen(requete, timeout=delai) as reponse:  # nosec B310  # schéma http(s) vérifié dans lire_config
        return json.loads(reponse.read(1_000_000).decode("utf-8"))


def en_attente(base, limite):
    lignes = base.execute("SELECT * FROM evenements WHERE envoye = 0 ORDER BY id LIMIT ?", (limite,)).fetchall()
    evenements = []
    for ligne in lignes:
        evenements.append({
            "uid": ligne["uid"], "date": ligne["date"], "source": ligne["source"], "projet": ligne["projet"],
            "branche": ligne["branche"], "auteur": ligne["auteur"], "commit_hash": ligne["commit_hash"],
            "message": ligne["message"], "fichiers": json.loads(ligne["fichiers"]), "verdict": ligne["verdict"],
            "code": ligne["code"], "etape_bloquante": ligne["etape_bloquante"], "duree_s": ligne["duree_s"],
            "options": json.loads(ligne["options"]), "etapes": json.loads(ligne["etapes"]),
            "trace": ligne["trace"], "detail": ligne["detail"], "machine": ligne["machine"]})
    return evenements


def nombre_en_attente(chemin_base):
    with journal.connexion(chemin_base) as base:
        return base.execute("SELECT COUNT(*) FROM evenements WHERE envoye = 0").fetchone()[0]


def marquer(base, evenements, uids, valeur):
    for ev in evenements:
        if ev["uid"] in uids:  # si le commit a été relié entre-temps, l'événement repartira avec sa mise à jour
            base.execute("UPDATE evenements SET envoye = ? WHERE uid = ? AND COALESCE(commit_hash, '') = ?",
                         (valeur, ev["uid"], ev["commit_hash"] or ""))


def resultat(etat, envoyes, chemin_base, message=""):
    return {"etat": etat, "envoyes": envoyes, "restants": nombre_en_attente(chemin_base), "message": message}


def envoyer(chemin_base=None, config=None, delai=DELAI_S):
    """Envoie les événements en attente. Ne lève jamais d'exception. Retourne un petit bilan."""
    chemin_base = chemin_base or journal.BASE_PAR_DEFAUT
    config = config or lire_config()
    if config is None:
        return resultat("non_configure", 0, chemin_base, "Aucun serveur configuré (make connecter URL=...).")
    envoyes = 0
    try:
        for _ in range(LOTS_MAX):
            with journal.connexion(chemin_base) as base:
                lot = en_attente(base, LOT)
            if not lot:
                break
            reponse = appeler(config, "/api/ingest", {"evenements": lot}, delai)
            acceptes = set(reponse.get("acceptes", []))
            rejetes = {r.get("uid") for r in reponse.get("rejetes", [])}
            with journal.connexion(chemin_base) as base:
                marquer(base, lot, acceptes, 1)
                marquer(base, lot, rejetes, 2)  # 2 = refusé par le serveur : on ne réessaie pas
            envoyes += len(acceptes)
            if not acceptes and not rejetes:
                break
    except erreurs_http.HTTPError as erreur:
        if erreur.code in (401, 403):
            return resultat("refuse", envoyes, chemin_base, "Jeton refusé par le serveur (révoqué ou incorrect).")
        return resultat("erreur", envoyes, chemin_base, "Le serveur a répondu avec l'erreur %d." % erreur.code)
    except (OSError, ValueError):  # serveur éteint, réseau coupé, délai dépassé, réponse illisible
        return resultat("injoignable", envoyes, chemin_base, "Serveur injoignable : événements gardés en attente.")
    return resultat("ok", envoyes, chemin_base)


def connecter(args):
    url = args.url.rstrip("/")
    if not adresse_valide(url):
        print("Adresse invalide : elle doit commencer par http:// ou https:// (exemple : http://192.168.1.10:8080).")
        return 64
    jeton = args.token or os.environ.get("SECUREGATE_TOKEN") or getpass.getpass("Jeton fourni par votre chef de projet : ")
    try:
        reponse = appeler({"url": url, "token": jeton.strip()}, "/api/ping", None, delai=5)
    except erreurs_http.HTTPError as erreur:
        print("Jeton refusé (erreur %d). Redemandez-en un à votre chef de projet." % erreur.code)
        return 1
    except (OSError, ValueError):
        print("Serveur injoignable à l'adresse %s. Vérifiez l'adresse, le réseau ou le pare-feu." % url)
        return 1
    chemin = ecrire_config(url, jeton.strip())
    print("Connecté au serveur %s en tant que « %s »." % (url, reponse.get("nom", "?")))
    print("Configuration enregistrée dans %s (lisible par vous seul)." % chemin)
    return 0


def main(argv=None):
    analyseur = argparse.ArgumentParser(description="Liaison avec le serveur central SecureGate.")
    sous = analyseur.add_subparsers(dest="commande", required=True)
    liaison = sous.add_parser("connecter", help="relie cette machine au serveur du chef de projet")
    liaison.add_argument("--url", required=True, help="adresse du serveur, ex. http://192.168.1.10:8080")
    liaison.add_argument("--token", help="jeton (sinon demandé sans affichage)")
    sous.add_parser("envoyer", help="envoie maintenant les événements en attente")
    sous.add_parser("statut", help="affiche l'état de la liaison")
    args = analyseur.parse_args(argv)
    if args.commande == "connecter":
        return connecter(args)
    config = lire_config()
    if args.commande == "statut":
        print("Serveur : %s" % (config["url"] if config else "non configuré"))
        print("Événements en attente d'envoi : %d" % nombre_en_attente(journal.BASE_PAR_DEFAUT))
        return 0
    bilan = envoyer()
    print("%d événement(s) envoyé(s), %d en attente. %s" % (bilan["envoyes"], bilan["restants"], bilan["message"]))
    return 0 if bilan["etat"] in ("ok", "non_configure") else 1


if __name__ == "__main__":
    sys.exit(main())
