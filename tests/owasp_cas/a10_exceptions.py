"""Cas de test des règles A10."""
import traceback


def api(donnees):
    try:
        return int(donnees)
    except ValueError as e:
        # ruleid: securegate-owasp-a10-detail-technique-expose
        return str(e), 400
    except OSError:
        # ruleid: securegate-owasp-a10-detail-technique-expose
        return traceback.format_exc(), 500
    # ok: securegate-owasp-a10-detail-technique-expose
    return "Erreur de saisie", 400


def silencieux(f):
    # ruleid: securegate-owasp-a10-erreur-avalee
    try:
        f()
    except ValueError:
        pass
    # ok: securegate-owasp-a10-erreur-avalee
    try:
        f()
    except ValueError:
        print("valeur invalide")


def nu(f):
    # ruleid: securegate-owasp-a10-capture-generale-nue
    try:
        f()
    except:
        print("erreur")
    # ok: securegate-owasp-a10-capture-generale-nue
    try:
        f()
    except KeyError:
        print("clé absente")


def verifier(f):
    # ruleid: securegate-owasp-a10-echec-ouvert
    try:
        return f()
    except Exception:
        return True
    # ok: securegate-owasp-a10-echec-ouvert
    try:
        return f()
    except Exception:
        return False
