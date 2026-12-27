"""Créneaux de livraison proposés aux clients."""

CRENEAUX = {"matin": (8, 12), "apres-midi": (13, 18)}


def creneau(heure):
    """Nom du créneau qui contient cette heure, ou None si personne ne livre à ce moment-là."""
    for nom, (debut, fin) in CRENEAUX.items():
        if debut <= heure < fin:
            return nom
    return None
