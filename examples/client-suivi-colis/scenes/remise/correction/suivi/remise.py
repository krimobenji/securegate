"""Remise de 10 % pour les commerçants, à partir de 10 colis."""


def prix_final(prix, nombre_de_colis):
    if nombre_de_colis >= 10:
        return round(prix * 0.9, 2)
    return prix
