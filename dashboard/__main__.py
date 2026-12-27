"""Lance le tableau de bord.

  python3 -m dashboard                    tableau de bord local (127.0.0.1)
  python3 -m dashboard --demo             données fictives (base séparée rapports/demo.db)
  python3 -m dashboard --serveur          serveur central de l'équipe (mot de passe obligatoire)
  python3 -m dashboard jeton creer NOM    crée un jeton pour une machine / un développeur
  python3 -m dashboard jeton lister       liste les jetons
  python3 -m dashboard jeton revoquer N   révoque le jeton n° N
"""
import argparse
import os
import sys
from pathlib import Path

from dashboard import central, demo_data
from dashboard.app import HOTE, PORT, create_app
from pipeline import journal

MOT_DE_PASSE_MIN = 8


def base_centrale():
    return Path(journal.BASE_PAR_DEFAUT).with_name("central.db")


def commande_jeton(args):
    chemin = args.db or base_centrale()
    if args.action == "creer":
        try:
            jeton = central.creer_jeton(chemin, args.nom)
        except ValueError as erreur:
            print("Erreur : %s" % erreur)
            return 64
        print("Jeton créé pour « %s ». Copiez-le maintenant : il ne sera plus jamais affiché.\n" % args.nom.strip())
        print("    %s\n" % jeton)
        print("Sur la machine de %s :  make connecter URL=http://<adresse-du-serveur>:%d" % (args.nom.strip(), PORT))
        return 0
    if args.action == "lister":
        jetons = central.lister_jetons(chemin)
        if not jetons:
            print("Aucun jeton. Créez-en un : python3 -m dashboard jeton creer \"Prénom Nom\"")
        for j in jetons:
            etat = "révoqué le " + j["revoque_le"] if j["revoque_le"] else "actif"
            print("%3d  %-25s créé le %s  dernier envoi : %s  [%s]" % (
                j["id"], j["nom"], j["cree_le"], j["dernier_vu"] or "jamais", etat))
        return 0
    if central.revoquer_jeton(chemin, args.numero):
        print("Jeton n° %d révoqué : cette machine ne peut plus envoyer." % args.numero)
        return 0
    print("Aucun jeton actif portant le n° %d." % args.numero)
    return 1


def main(argv=None):
    analyseur = argparse.ArgumentParser(prog="python3 -m dashboard", description=__doc__,
                                        formatter_class=argparse.RawDescriptionHelpFormatter)
    analyseur.add_argument("--demo", action="store_true", help="données fictives (n'abîme pas le vrai journal)")
    analyseur.add_argument("--serveur", action="store_true", help="serveur central : écoute sur le réseau, mot de passe obligatoire")
    # 0.0.0.0 voulu : le serveur doit être joignable par les autres postes (mot de passe + jetons obligatoires)
    analyseur.add_argument("--ecoute", default="0.0.0.0",  # nosec B104
                           help="adresse d'écoute en mode --serveur (0.0.0.0 par défaut)")
    analyseur.add_argument("--port", type=int, default=PORT, help="port (%d par défaut)" % PORT)
    analyseur.add_argument("--db", help="chemin d'un journal SQLite")
    sous = analyseur.add_subparsers(dest="commande")
    jeton = sous.add_parser("jeton", help="gérer les jetons des machines")
    actions = jeton.add_subparsers(dest="action", required=True)
    actions.add_parser("creer", help="créer un jeton").add_argument("nom")
    actions.add_parser("lister", help="lister les jetons")
    actions.add_parser("revoquer", help="révoquer un jeton").add_argument("numero", type=int)
    args = analyseur.parse_args(argv)

    if args.commande == "jeton":
        return commande_jeton(args)
    hote = HOTE
    if args.serveur:
        if args.demo:
            analyseur.error("--serveur et --demo sont incompatibles")
        mot_de_passe = os.environ.get("SECUREGATE_MOT_DE_PASSE", "")
        if len(mot_de_passe) < MOT_DE_PASSE_MIN:
            print("Refus de démarrer : définissez d'abord un mot de passe d'au moins %d caractères.\n"
                  "  export SECUREGATE_MOT_DE_PASSE='votre-mot-de-passe'   (utilisateur de connexion : chef)" % MOT_DE_PASSE_MIN)  # nosecret  # texte d'aide
            return 2
        hote = args.ecoute
        chemin = args.db or base_centrale()
        print("Serveur central SecureGate : base %s" % chemin)
        print("Accès au tableau de bord : http://<adresse-de-ce-poste>:%d  (utilisateur : chef)" % args.port)
        print("Attention : HTTP non chiffré. Réservez-le au réseau local / VPN, ou placez-le derrière un proxy HTTPS.")
    elif args.demo:
        chemin = Path(journal.BASE_PAR_DEFAUT).with_name("demo.db")
        chemin.parent.mkdir(parents=True, exist_ok=True)
        print("Mode démonstration : %d événements fictifs générés." % demo_data.generer(chemin))
    else:
        chemin = args.db or journal.BASE_PAR_DEFAUT
    print("Tableau de bord SecureGate : http://%s:%d  (Ctrl+C pour arrêter)" % (hote, args.port))
    create_app(chemin, demo=args.demo).run(host=hote, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
