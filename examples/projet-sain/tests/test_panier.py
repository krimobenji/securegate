from boutique import panier


def test_total():
    assert panier.total([(2.0, 3), (1.5, 2)]) == 9.0


def test_total_vide():
    assert panier.total([]) == 0


def test_produit_trouve():
    assert panier.chercher_produit(panier.base_de_test(), "stylo") == ("stylo", 1.5)


def test_injection_sans_effet():
    assert panier.chercher_produit(panier.base_de_test(), "x' OR '1'='1") is None


def test_cle_api_depuis_environnement(monkeypatch):
    monkeypatch.setenv("BOUTIQUE_API_KEY", "valeur")
    assert panier.cle_api() == "valeur"
