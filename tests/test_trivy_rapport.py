"""Tests de l'étape 6.3 : décision SecureGate sur les rapports Trivy (CRITICAL/HIGH bloquent, le reste avertit)."""
import json
from pathlib import Path

from scripts import trivy_rapport


def vuln(identifiant, gravite, paquet="urllib3", installee="1.26.4", corrigee="1.26.5"):
    v = {"VulnerabilityID": identifiant, "PkgName": paquet, "InstalledVersion": installee, "Severity": gravite}
    if corrigee:
        v["FixedVersion"] = corrigee
    return v


def rapport(tmp_path, *vulnerabilites, nom="dependances.json"):
    chemin = tmp_path / nom
    resultats = [{"Target": "sbom", "Vulnerabilities": list(vulnerabilites)}] if vulnerabilites else [{"Target": "sbom"}]
    chemin.write_text(json.dumps({"SchemaVersion": 2, "Results": resultats}), encoding="utf-8")
    return str(chemin)


def test_high_et_critical_bloquent_avec_le_correctif(tmp_path, capsys):
    for gravite in ("HIGH", "CRITICAL"):
        assert trivy_rapport.main([rapport(tmp_path, vuln("CVE-2021-33503", gravite))]) == 1
        sortie = capsys.readouterr().out
        assert "BLOQUÉ" in sortie and "1.26.5" in sortie and "::error title=%s dependances::" % gravite in sortie


def test_medium_low_unknown_avertissent_sans_bloquer(tmp_path, capsys):
    chemin = rapport(tmp_path, vuln("CVE-1", "MEDIUM"), vuln("CVE-2", "LOW", corrigee=""), vuln("CVE-3", "UNKNOWN"))
    assert trivy_rapport.main([chemin]) == 0
    sortie = capsys.readouterr().out
    assert "AVERTISSEMENT : 3 vulnérabilité(s)" in sortie and "aucun correctif" in sortie
    assert sortie.count("::warning title=") == 3 and "::error" not in sortie


def test_les_blocantes_sont_listees_avant_les_avertissements(tmp_path, capsys):
    trivy_rapport.main([rapport(tmp_path, vuln("CVE-LOW", "LOW"), vuln("CVE-HIGH", "HIGH"), vuln("CVE-MED", "MEDIUM"))])
    sortie = capsys.readouterr().out
    assert sortie.index("CVE-HIGH") < sortie.index("CVE-MED") < sortie.index("CVE-LOW") or sortie.index("CVE-HIGH") < sortie.index("CVE-LOW")


def test_aucune_vulnerabilite_ni_resultat(tmp_path, capsys):
    assert trivy_rapport.main([rapport(tmp_path)]) == 0
    chemin = tmp_path / "vide.json"
    chemin.write_text(json.dumps({"SchemaVersion": 2}), encoding="utf-8")
    assert trivy_rapport.main([str(chemin)]) == 0
    assert "Aucune vulnérabilité connue" in capsys.readouterr().out


def test_rapport_absent_illisible_ou_invalide_bloque(tmp_path, capsys):
    assert trivy_rapport.main([str(tmp_path / "absent.json")]) == 1
    (tmp_path / "casse.json").write_text("{pas du json", encoding="utf-8")
    assert trivy_rapport.main([str(tmp_path / "casse.json")]) == 1
    (tmp_path / "autre.json").write_text(json.dumps({"hello": 1}), encoding="utf-8")
    assert trivy_rapport.main([str(tmp_path / "autre.json")]) == 1
    (tmp_path / "liste.json").write_text("[1, 2]", encoding="utf-8")
    assert trivy_rapport.main([str(tmp_path / "liste.json")]) == 1
    assert capsys.readouterr().out.count("::error title=Trivy") == 4


def test_un_seul_rapport_defaillant_suffit_a_bloquer(tmp_path):
    bon = rapport(tmp_path, nom="image.json")
    assert trivy_rapport.main([bon]) == 0
    assert trivy_rapport.main([bon, str(tmp_path / "manque.json")]) == 1


def test_la_synthese_est_ajoutee_au_resume_du_run(tmp_path, monkeypatch):
    resume = tmp_path / "resume.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(resume))
    trivy_rapport.main([rapport(tmp_path, vuln("CVE-1", "HIGH"))])
    assert "Vulnérabilités connues (Trivy)" in resume.read_text(encoding="utf-8")


def test_sans_argument_erreur_d_usage(capsys):
    assert trivy_rapport.main([]) == 2
