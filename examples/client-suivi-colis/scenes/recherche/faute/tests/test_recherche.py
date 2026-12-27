from suivi import depot
from suivi.recherche import par_ville


def test_recherche_par_ville(tmp_path):
    chemin = str(tmp_path / "colis.db")
    depot.initialiser(chemin)
    depot.ajouter(chemin, "CO-1", "A", "Rabat")
    depot.ajouter(chemin, "CO-2", "B", "Fès")
    assert par_ville(chemin, "Rabat") == ["CO-1"]
