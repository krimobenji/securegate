"""Cas de test des règles A07."""
import jwt


def jetons(texte, cle):
    # ruleid: securegate-owasp-a07-jeton-non-verifie
    a = jwt.decode(texte, options={"verify_signature": False})
    # ruleid: securegate-owasp-a07-jeton-non-verifie
    b = jwt.decode(texte, cle, algorithms=["none"])
    # ok: securegate-owasp-a07-jeton-non-verifie
    c = jwt.decode(texte, cle, algorithms=["HS256"])
    return a, b, c


def connexion(password, user, stocke, token, attendu):
    # ruleid: securegate-owasp-a07-mot-de-passe-code-en-dur
    if password == "admin123":
        return True
    # ok: securegate-owasp-a07-mot-de-passe-code-en-dur
    if password == "":
        return False
    # ruleid: securegate-owasp-a07-comparaison-non-sure
    if token == attendu:
        return True
    # ruleid: securegate-owasp-a07-comparaison-non-sure
    if user.password == stocke:
        return True
    # ok: securegate-owasp-a07-comparaison-non-sure
    if token is None:
        return False
    # ok: securegate-owasp-a07-comparaison-non-sure
    if user == stocke:
        return True
    return False
