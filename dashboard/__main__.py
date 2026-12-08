"""Lance le tableau de bord : python3 -m dashboard (ou make dashboard).

  --demo       données fictives (base séparée rapports/demo.db) pour présenter l'outil
  --db CHEMIN  lire un autre journal
"""
import argparse
from pathlib import Path

from dashboard import demo_data
from dashboard.app import HOTE, PORT, create_app
from pipeline import journal


def main(argv=None):
    analyseur = argparse.ArgumentParser(prog="python3 -m dashboard", description=__doc__,
                                        formatter_class=argparse.RawDescriptionHelpFormatter)
    analyseur.add_argument("--demo", action="store_true", help="données fictives (n'abîme pas le vrai journal)")
    analyseur.add_argument("--db", help="chemin d'un journal SQLite")
    args = analyseur.parse_args(argv)
    if args.demo:
        chemin = Path(journal.BASE_PAR_DEFAUT).with_name("demo.db")
        chemin.parent.mkdir(parents=True, exist_ok=True)
        print("Mode démonstration : %d événements fictifs générés." % demo_data.generer(chemin))
    else:
        chemin = args.db or journal.BASE_PAR_DEFAUT
    print("Tableau de bord SecureGate : http://%s:%d  (Ctrl+C pour arrêter)" % (HOTE, PORT))
    create_app(chemin, demo=args.demo).run(host=HOTE, port=PORT)


if __name__ == "__main__":
    main()
