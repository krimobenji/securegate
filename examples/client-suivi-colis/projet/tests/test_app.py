import pytest

from suivi import depot
from suivi.app import creer_app


@pytest.fixture
def client(tmp_path):
    chemin = str(tmp_path / "colis.db")
    app = creer_app(chemin)
    depot.ajouter(chemin, "CO-7F3K9", "Mme Idrissi", "Rabat", "en livraison")
    return app.test_client()


def test_sante(client):
    assert client.get("/sante").get_json() == {"etat": "ok"}


def test_suivre_un_colis_sans_montrer_le_destinataire(client):
    reponse = client.get("/colis/CO-7F3K9")
    assert reponse.status_code == 200 and reponse.get_json()["etat"] == "en livraison"
    assert "Idrissi" not in reponse.get_data(as_text=True)


def test_colis_inconnu(client):
    assert client.get("/colis/RIEN").status_code == 404
