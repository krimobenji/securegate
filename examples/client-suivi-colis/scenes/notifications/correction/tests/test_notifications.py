from suivi import notifications


def test_message_avec_cle_configuree(monkeypatch):
    monkeypatch.setenv("SUIVI_COLIS_CLE_SMS", "valeur-de-test")
    requete = notifications.preparer_sms("0600000000", "CO-1")
    assert "CO-1" in requete["texte"] and requete["cle"]
