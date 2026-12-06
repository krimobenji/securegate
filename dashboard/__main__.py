"""Lance le tableau de bord : python3 -m dashboard (ou make dashboard)."""
from dashboard.app import HOTE, PORT, create_app

if __name__ == "__main__":
    print("Tableau de bord SecureGate : http://%s:%d  (Ctrl+C pour arrêter)" % (HOTE, PORT))
    create_app().run(host=HOTE, port=PORT)
