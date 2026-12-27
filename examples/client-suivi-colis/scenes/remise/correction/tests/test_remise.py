from suivi.remise import prix_final


def test_remise_a_partir_de_dix_colis():
    assert prix_final(100, 9) == 100
    assert prix_final(100, 10) == 90
