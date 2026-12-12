"""Cas de test des règles A09."""
import logging

logger = logging.getLogger(__name__)


def connexion(user, password, token):
    # ruleid: securegate-owasp-a09-secret-dans-journal
    logger.info("connexion", password)
    # ruleid: securegate-owasp-a09-secret-dans-journal
    print(f"jeton reçu : {token}")
    # ok: securegate-owasp-a09-secret-dans-journal
    logger.info("connexion de %s", user)
    # ok: securegate-owasp-a09-secret-dans-journal
    print("mot de passe incorrect")


def silence():
    # ruleid: securegate-owasp-a09-journalisation-desactivee
    logging.disable(logging.CRITICAL)


def faux_positifs(repository, password, user):
    # ok: securegate-owasp-a09-secret-dans-journal
    repository.creer(user, password)
    # ok: securegate-owasp-a09-secret-dans-journal
    verifier_mot_de_passe(password, user)
    # ok: securegate-owasp-a09-journalisation-desactivee
    logger.setLevel(logging.INFO)
