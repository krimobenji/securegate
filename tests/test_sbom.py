"""Tests de l'étape 6.2 : inventaire des dépendances (SBOM CycloneDX)."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent
SCRIPT = RACINE / "scripts" / "sbom.py"
WORKFLOW = RACINE / ".github" / "workflows" / "securegate.yml"

pytest.importorskip("cyclonedx_py", reason="cyclonedx-bom n'est pas installé")


def lancer(cwd, *args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=cwd, capture_output=True, text=True, timeout=120)


def test_sbom_du_projet_contient_chaque_dependance_epinglee(tmp_path):
    r = lancer(RACINE, "--requirements", str(RACINE / "requirements.txt"), "--sortie", str(tmp_path / "s.json"), "--nom", "securegate")
    assert r.returncode == 0, r.stdout + r.stderr
    sbom = json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.6"
    assert sbom["serialNumber"].startswith("urn:uuid:")
    assert sbom["metadata"]["component"]["name"] == "securegate" and sbom["metadata"]["component"]["type"] == "application"
    attendu = re.findall(r"^([A-Za-z0-9._-]+)==([^\s#]+)", (RACINE / "requirements.txt").read_text(), re.M)
    purls = {c["purl"] for c in sbom["components"]}
    assert len(attendu) >= 10 and len(sbom["components"]) == len(attendu)
    for nom, version in attendu:
        assert "pkg:pypi/%s@%s" % (re.sub(r"[-_.]+", "-", nom).lower(), version) in purls
    assert "SBOM CycloneDX 1.6" in r.stdout


def test_sbom_ignore_commentaires_options_et_marqueurs(tmp_path):
    (tmp_path / "autre.txt").write_text("Jinja2==3.1.6\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(
        "# commentaire\n-r autre.txt\n--index-url https://pypi.org/simple\nFlask==3.1.3  # web\n"
        "Some_Pkg[extra]==1.0 ; python_version > '3'\n", encoding="utf-8")
    r = lancer(tmp_path, "--sortie", "sortie/s.json", "--nom", "demo")
    assert r.returncode == 0, r.stdout + r.stderr
    purls = {c["purl"] for c in json.loads((tmp_path / "sortie" / "s.json").read_text())["components"]}
    assert purls == {"pkg:pypi/flask@3.1.3", "pkg:pypi/some-pkg@1.0", "pkg:pypi/jinja2@3.1.6"}


def test_dependance_sans_version_exacte_est_refusee(tmp_path):
    (tmp_path / "requirements.txt").write_text("Flask==3.1.3\nrequests>=2\nnumpy\n", encoding="utf-8")
    r = lancer(tmp_path, "--sortie", "s.json")
    assert r.returncode == 3
    assert "requests>=2" in r.stdout and "numpy" in r.stdout and "flask==3.1.3" in r.stdout
    assert not (tmp_path / "s.json").exists()


def test_fichier_requirements_introuvable(tmp_path):
    r = lancer(tmp_path)
    assert r.returncode == 2 and "introuvable" in r.stdout


def test_le_workflow_produit_et_conserve_le_sbom():
    t = WORKFLOW.read_text(encoding="utf-8")
    assert "run: python scripts/sbom.py" in t
    assert re.search(r"name: sbom-cyclonedx\n\s+path: rapports/sbom/sbom.cdx.json", t)
    assert "if-no-files-found: error" in t
    assert "cyclonedx-bom==" in (RACINE / "requirements-dev.txt").read_text()


def test_sbom_incomplet_du_generateur_est_detecte(tmp_path, monkeypatch, capsys):
    import importlib.util
    spec = importlib.util.spec_from_file_location("sbom_script", SCRIPT)
    sbom = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sbom)
    (tmp_path / "requirements.txt").write_text("Flask==3.1.3\nJinja2==3.1.6\n", encoding="utf-8")

    vrai_run = subprocess.run

    def faux_generateur(commande, **kwargs):  # un générateur qui « oublie » Jinja2 (git describe reste réel)
        if "-o" not in commande:
            return vrai_run(commande, **kwargs)
        Path(commande[commande.index("-o") + 1]).write_text(json.dumps({
            "metadata": {}, "components": [{"name": "Flask", "version": "3.1.3", "purl": "pkg:pypi/flask@3.1.3"}]}))
        return subprocess.CompletedProcess(commande, 0, "", "")

    monkeypatch.setattr(sbom.subprocess, "run", faux_generateur)
    assert sbom.produire(tmp_path / "requirements.txt", tmp_path / "s.json", "demo") == 1
    assert "absents : jinja2" in capsys.readouterr().out
