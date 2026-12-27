from suivi.sauvegarde import commande


def test_commande(monkeypatch):
    monkeypatch.setenv("SUIVI_COLIS_SAUVEGARDE", "valeur-de-test")
    assert commande("colis.db")[-1] == "colis.db"
