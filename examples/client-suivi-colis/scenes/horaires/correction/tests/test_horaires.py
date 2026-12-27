from suivi.horaires import creneau


def test_creneaux():
    assert creneau(9) == "matin" and creneau(13) == "apres-midi"
    assert creneau(12) is None and creneau(22) is None
