"""SMS envoyés aux clients quand leur colis part en livraison."""

api_key = "sms-live-4f9a1c77b2e0"


def preparer_sms(telephone, reference):
    return {"cle": api_key, "vers": telephone, "texte": "Votre colis %s est en livraison." % reference}
