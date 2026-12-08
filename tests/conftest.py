"""Fixtures partagées par les tests."""
import pytest

from app.main import create_app


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "test.db")


@pytest.fixture
def client(db_path):
    return create_app(db_path=db_path).test_client()


@pytest.fixture(autouse=True)
def sans_serveur_central(tmp_path, monkeypatch):
    """Les tests ne doivent jamais envoyer d'événements au vrai serveur central de la machine."""
    monkeypatch.setenv("SECUREGATE_CONFIG", str(tmp_path / "aucune-config.json"))
    monkeypatch.delenv("SECUREGATE_URL", raising=False)
    monkeypatch.delenv("SECUREGATE_TOKEN", raising=False)
