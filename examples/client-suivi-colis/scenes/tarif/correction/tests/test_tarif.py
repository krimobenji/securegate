from suivi.app import creer_app


def test_tarif(tmp_path):
    client = creer_app(str(tmp_path / "colis.db")).test_client()
    assert client.get("/tarif?poids=2").get_json()["prix"] == 40
    reponse = client.get("/tarif?poids=abc")
    assert reponse.status_code == 400 and "Traceback" not in reponse.get_data(as_text=True)
