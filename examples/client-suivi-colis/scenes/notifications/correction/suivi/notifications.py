"""SMS envoyés aux clients quand leur colis part en livraison."""
import os


def preparer_sms(telephone, reference):
    return {"cle": os.environ["SUIVI_COLIS_CLE_SMS"], "vers": telephone,
            "texte": "Votre colis %s est en livraison." % reference}
