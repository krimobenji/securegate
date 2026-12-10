from annuaire import contacts


def test_chercher():
    assert contacts.chercher(contacts.base(), "ali") == [("ali", "0600")]
