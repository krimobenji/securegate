"""État d'un colis confié à un transporteur partenaire."""
import requests


def etat_chez_partenaire(adresse, reference):
    reponse = requests.get("%s/colis/%s" % (adresse, reference), timeout=5)
    reponse.raise_for_status()
    return reponse.json()["etat"]
