from suivi import partenaire


class FausseReponse:
    def raise_for_status(self):
        return None

    def json(self):
        return {"etat": "livré"}


def test_etat_chez_partenaire(monkeypatch):
    monkeypatch.setattr(partenaire.requests, "get", lambda adresse, timeout: FausseReponse())
    assert partenaire.etat_chez_partenaire("https://partenaire.example", "CO-1") == "livré"
