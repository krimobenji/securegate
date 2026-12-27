"""Tests de l'étape B1 : SecureGate contrôle n'importe quel projet Python (securegate.json, securegate init...)."""
import json
import os
import socket
import stat
import subprocess
import sys
import textwrap
from datetime import datetime
from pathlib import Path

import pytest

from pipeline import cli, devsecops, journal, projet

RACINE = Path(__file__).resolve().parent.parent
SECRET_SCAN = RACINE / "security" / "secret_scan.py"


@pytest.fixture(autouse=True)
def sans_variables_git(monkeypatch):
    for nom in list(os.environ):
        if nom.startswith("GIT_"):
            monkeypatch.delenv(nom)


def git(dossier, *args):
    return subprocess.run(["git", *args], cwd=dossier, capture_output=True, text=True)


def creer_client(tmp_path, nom="client", avec_tests=True, avec_git=True):
    dossier = tmp_path / nom
    (dossier / "src").mkdir(parents=True)
    (dossier / "src" / "__init__.py").write_text("")
    (dossier / "src" / "calcul.py").write_text("def double(x):\n    return 2 * x\n")
    if avec_tests:
        (dossier / "tests").mkdir()
        (dossier / "tests" / "test_calcul.py").write_text("from src.calcul import double\n\n\ndef test_double():\n    assert double(2) == 4\n")
    if avec_git:
        git(dossier, "init", "-q", "-b", "main")
        git(dossier, "config", "user.name", "Sara")
        git(dossier, "config", "user.email", "sara@example.test")
    return dossier


@pytest.fixture
def isole(tmp_path, monkeypatch):
    """Rend la chaîne réutilisable : les variables globales modifiées par --cible sont restaurées à la fin du test."""
    for nom in ("CIBLE", "CONFIG", "DOSSIER_RAPPORTS"):
        monkeypatch.setattr(devsecops, nom, getattr(devsecops, nom))
    monkeypatch.setattr(devsecops, "DOSSIER_RAPPORTS", tmp_path / "rapports")
    monkeypatch.chdir(tmp_path)
    return tmp_path / "rapports" / "securegate.db"


def lancer(client, *options):
    return devsecops.main(["--cible", str(client), *options])


# --- détection et configuration (securegate.json) ------------------------------------

def test_detection_src_puis_app_puis_paquets_puis_racine(tmp_path):
    a = tmp_path / "a"; (a / "src").mkdir(parents=True); (a / "src" / "m.py").write_text("x = 1")
    assert projet.detecter_sources(a) == ["src"]
    b = tmp_path / "b"; (b / "mon_paquet").mkdir(parents=True); (b / "mon_paquet" / "__init__.py").write_text("")
    assert projet.detecter_sources(b) == ["mon_paquet"]
    c = tmp_path / "c"; c.mkdir(); (c / "script.py").write_text("x = 1")
    assert projet.detecter_sources(c) == ["."]
    d = tmp_path / "d"; d.mkdir(); (d / "README.md").write_text("rien")
    assert projet.detecter_sources(d) == []


def test_detection_ignore_venv_et_node_modules(tmp_path):
    a = tmp_path / "a"; (a / ".venv" / "lib").mkdir(parents=True); (a / ".venv" / "lib" / "x.py").write_text("x = 1")
    assert projet.detecter_sources(a) == []


def test_detection_des_tests(tmp_path):
    assert projet.a_des_tests(creer_client(tmp_path, avec_tests=True))
    assert not projet.a_des_tests(creer_client(tmp_path, "sans", avec_tests=False))


def test_charger_sans_fichier_utilise_la_detection(tmp_path):
    config, origine = projet.charger(creer_client(tmp_path))
    assert origine == "détection automatique" and config["sources"] == ["src"] and config["tests"]["commande"]


def test_charger_fichier_valide(tmp_path):
    client = creer_client(tmp_path)
    (client / "securegate.json").write_text(json.dumps({"nom": "boutique", "tests": None}))
    config, origine = projet.charger(client)
    assert origine == "securegate.json" and config["nom"] == "boutique" and config["tests"] is None


@pytest.mark.parametrize("contenu, extrait", [
    ('{"cle_inconnue": 1}', "inconnue"),
    ('{"nom": "../evil"}', "nom"),
    ('{"nom": "a/b"}', "nom"),
    ('{"sources": ["../dehors"]}', "sort du projet"),
    ('{"sources": ["inexistant"]}', "n'existe pas"),
    ('{"sources": []}', "sources"),
    ('{"tests": {"couverture_min": 150}}', "couverture_min"),
    ('{"tests": "pytest"}', "tests"),
    ('{"tests": {"commande": "pytest \\"mal fermé"}}', "guillemets"),
    ('{"demarrage": {"commande": "python app.py", "chemin": "health"}}', "chemin"),
    ('{"demarrage": {"chemin": "/"}}', "demarrage"),
    ('{"version": 99}', "version"),
    ('pas du json', "illisible"),
    ('[1, 2]', "objet"),
])
def test_configuration_invalide(tmp_path, contenu, extrait):
    client = creer_client(tmp_path)
    (client / "securegate.json").write_text(contenu)
    with pytest.raises(projet.ConfigInvalide) as erreur:
        projet.charger(client)
    assert extrait in str(erreur.value)


def test_nom_par_defaut_nettoye(tmp_path):
    assert projet.nom_par_defaut(tmp_path / "Mon projet (copie)") == "Mon projet -copie-"
    assert projet.nom_par_defaut(tmp_path / ".cache") == "cache"


def test_commande_remplace_python_et_port_sans_shell():
    assert projet.commande("{python} app.py --port {port}", "/usr/bin/python3", 8123) == ["/usr/bin/python3", "app.py", "--port", "8123"]
    assert projet.commande("echo 'a ; rm -rf /'", "p") == ["echo", "a ; rm -rf /"]  # jamais interprété par un shell


def test_python_du_projet_prefere_son_venv(tmp_path):
    client = creer_client(tmp_path)
    assert projet.python_de_la_cible(client, "/moteur/python") == "/moteur/python"
    (client / ".venv" / "bin").mkdir(parents=True)
    (client / ".venv" / "bin" / "python").write_text("")
    assert projet.python_de_la_cible(client, "/moteur/python") == str(client / ".venv" / "bin" / "python")


# --- détecteur de secrets ----------------------------------------------------------------

def scan(dossier, *chemins):
    r = subprocess.run([sys.executable, str(SECRET_SCAN), *chemins], cwd=dossier, capture_output=True, text=True)
    return r.returncode, r.stdout


def test_secret_scan_plusieurs_dossiers_env_et_exclusions(tmp_path):
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir(); (tmp_path / ".venv").mkdir(); (tmp_path / "node_modules").mkdir()
    (tmp_path / "a" / "x.py").write_text('password = "hunter2xx"\n')
    (tmp_path / "b" / ".env").write_text("DB_PASSWORD=supersecret1\nAPI_KEY=$DEPUIS_ENV\nDEBUG=1\n")
    (tmp_path / ".venv" / "z.py").write_text('password = "zzzzzzzz"\n')
    (tmp_path / "node_modules" / "z.py").write_text('password = "zzzzzzzz"\n')
    code, sortie = scan(tmp_path, ".")
    assert code == 1 and "a/x.py:1" in sortie and "b/.env:1" in sortie
    assert ".venv" not in sortie and "node_modules" not in sortie and "DEBUG" not in sortie and ":2 " not in sortie
    assert scan(tmp_path, "a", "b")[0] == 1


def test_secret_scan_nosecret_et_fichier_binaire(tmp_path):
    (tmp_path / "ok.py").write_text('password = "abcd1234"  # nosecret\n')
    (tmp_path / "bin.py").write_bytes(b"\xff\xfe password\n")
    assert scan(tmp_path, ".")[0] == 0


# --- la chaîne sur un projet client ------------------------------------------------------

def test_projet_sain_est_autorise_et_etapes_non_applicables_signalees(isole, tmp_path, capsys):
    client = creer_client(tmp_path)
    assert lancer(client, "--stages", "1-4") == 0
    sortie = capsys.readouterr().out
    assert "[1/5] Tests fonctionnels ............. OK" in sortie
    assert "NON APPLICABLE" in sortie and "demarrage" in sortie


def test_secret_dans_le_projet_client_bloque_avec_le_bon_chemin(isole, tmp_path, capsys):
    client = creer_client(tmp_path)
    (client / "src" / "config.py").write_text('MOT_DE_PASSE = "prod-hunter2"\n')
    assert lancer(client, "--stages", "3,4") == 20
    sortie = capsys.readouterr().out
    assert "src/config.py (ligne 1)" in sortie and "LIVRAISON BLOQUÉE" in sortie


def test_bandit_sur_le_projet_client(isole, tmp_path, capsys):
    client = creer_client(tmp_path)
    (client / "src" / "db.py").write_text("def q(c, n):\n    return c.execute(\"SELECT * FROM t WHERE n = '\" + n + \"'\")\n")
    assert lancer(client, "--stages", "4") == 30
    assert "src/db.py (ligne 2)" in capsys.readouterr().out


def test_tests_du_client_en_echec(isole, tmp_path, capsys):
    client = creer_client(tmp_path)
    (client / "tests" / "test_calcul.py").write_text("def test_faux():\n    assert 1 == 2\n")
    assert lancer(client, "--stages", "1") == 10
    assert "test_faux" in capsys.readouterr().out


def test_sans_tests_l_etape_1_est_non_applicable(isole, tmp_path, capsys):
    client = creer_client(tmp_path, avec_tests=False)
    assert lancer(client, "--stages", "1") == 0
    assert "aucun test configuré" in capsys.readouterr().out


def test_pytest_absent_chez_le_client_est_un_probleme_d_environnement(isole, tmp_path, monkeypatch, capsys):
    client = creer_client(tmp_path)
    faux = client / ".venv" / "bin"
    faux.mkdir(parents=True)
    (faux / "python").write_text("#!/bin/sh\nexit 1\n")
    (faux / "python").chmod(0o755)
    assert lancer(client, "--stages", "1") == 2
    assert "pytest" in capsys.readouterr().out


def test_couverture_exigee_par_le_client(isole, tmp_path, capsys):
    client = creer_client(tmp_path)
    (client / "securegate.json").write_text(json.dumps({"tests": {"commande": "{python} -m pytest -q", "couverture_min": 100}}))
    (client / "src" / "autre.py").write_text("def inutile():\n    return 1\n")
    assert lancer(client, "--stages", "1") == 10
    assert "couverture" in capsys.readouterr().out


def serveur_minimal(client, repond=True):
    code = ("import http.server, os, sys\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        self.send_response(200 if %s else 500); self.end_headers(); self.wfile.write(b'ok')\n"
            "    def log_message(self, *a): pass\n"
            "http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\n") % repond
    (client / "serveur.py").write_text(code)


def test_demarrage_configure_reussit(isole, tmp_path, capsys):
    client = creer_client(tmp_path)
    serveur_minimal(client)
    (client / "securegate.json").write_text(json.dumps({"demarrage": {"commande": "{python} serveur.py {port}", "chemin": "/sante", "delai_s": 10}}))
    assert lancer(client, "--stages", "2") == 0
    sortie = capsys.readouterr().out
    assert "[2/5] Démarrage de l'application" in sortie and "NON APPLICABLE" not in sortie and "OK" in sortie


def test_demarrage_configure_en_erreur_http(isole, tmp_path, capsys):
    client = creer_client(tmp_path)
    serveur_minimal(client, repond=False)
    (client / "securegate.json").write_text(json.dumps({"demarrage": {"commande": "{python} serveur.py {port}"}}))
    assert lancer(client, "--stages", "2") == 15
    assert "500" in capsys.readouterr().out


def test_demarrage_commande_introuvable(isole, tmp_path, capsys):
    client = creer_client(tmp_path)
    (client / "securegate.json").write_text(json.dumps({"demarrage": {"commande": "commande-qui-n-existe-pas {port}"}}))
    assert lancer(client, "--stages", "2") == 15
    assert "impossible à lancer" in capsys.readouterr().out


def test_cible_inexistante_ou_configuration_invalide_sortent_en_64(isole, tmp_path, capsys):
    assert lancer(tmp_path / "nexiste-pas") == 64
    client = creer_client(tmp_path)
    (client / "securegate.json").write_text('{"nom": "../x"}')
    assert lancer(client) == 64
    assert "securegate.json" in capsys.readouterr().out


def test_journal_unique_par_poste_nom_du_projet_et_traces_par_projet(isole, tmp_path):
    client = creer_client(tmp_path, "dossier-local")
    (client / "securegate.json").write_text(json.dumps({"nom": "boutique-api"}))
    lancer(client, "--stages", "3,4", "--source", "pre-push")
    ligne = journal.lister(isole, 1)[0]
    assert ligne["projet"] == "boutique-api" and ligne["source"] == "pre-push" and ligne["verdict"] == "PARTIEL"
    assert (tmp_path / "rapports" / "projets" / "boutique-api").is_dir()
    etapes = json.loads(ligne["etapes"])
    assert not any(e.get("non_applicable") for e in etapes if e["num"] in (3, 4))


def test_etape_non_applicable_enregistree_dans_le_journal(isole, tmp_path):
    client = creer_client(tmp_path)
    lancer(client, "--stages", "1,2")
    etapes = json.loads(journal.lister(isole, 1)[0]["etapes"])
    assert [e["num"] for e in etapes if e.get("non_applicable")] == [2]
    assert "demarrage" in [e for e in etapes if e["num"] == 2][0]["detail"]


def test_securegate_lui_meme_reste_controle_comme_avant(isole):
    assert devsecops.CONFIG is None and devsecops.sources_controlees() == ["app", "pipeline", "security", "dashboard", "scripts"]
    cmd = devsecops.etapes()[0]["cmd"]
    assert "--cov=app" in cmd and "--cov=pipeline" in cmd and "--cov-fail-under=80" in cmd


# --- liaison commit / contrôle : un projet ne vole pas l'événement d'un autre ----------------

def test_lier_commit_distingue_les_projets(tmp_path):
    base = tmp_path / "j.db"
    projet_b = creer_client(tmp_path, "b")
    git(projet_b, "add", "-A"); git(projet_b, "commit", "-qm", "init b")
    for nom in ("projet-a", "projet-b"):
        journal.enregistrer(base, {"date": datetime.now().isoformat(timespec="seconds"), "source": "pre-commit", "projet": nom,
                                   "branche": "main", "auteur": "Sara", "commit_hash": None, "message": None, "fichiers": [],
                                   "verdict": "PARTIEL", "code": 0, "etape_bloquante": None, "duree_s": 1, "options": {},
                                   "etapes": [], "trace": "x", "detail": None})
    numero = journal.lier_commit(base, projet_b, projet="projet-b")
    lignes = {l["projet"]: l for l in journal.lister(base, 10)}
    assert lignes["projet-b"]["commit_hash"] and lignes["projet-a"]["commit_hash"] is None and numero == lignes["projet-b"]["id"]


# --- securegate init / status / retirer / check -----------------------------------------------

def hooks_de(client):
    return client / ".git" / "hooks"


def test_init_cree_configuration_et_hooks_executables(tmp_path, capsys):
    client = creer_client(tmp_path)
    assert cli.main(["init", "--cible", str(client), "--nom", "boutique-api"]) == 0
    assert json.loads((client / "securegate.json").read_text())["nom"] == "boutique-api"
    for nom in cli.HOOKS:
        fichier = hooks_de(client) / nom
        assert os.access(fichier, os.X_OK) and cli.MARQUEUR_HOOK in fichier.read_text()
    assert "--cible" in (hooks_de(client) / "pre-commit").read_text() and "--stages 3-5" in (hooks_de(client) / "pre-commit").read_text()
    assert "--source pre-push" in (hooks_de(client) / "pre-push").read_text()
    assert "securegate check" in capsys.readouterr().out


def test_init_fonctionne_depuis_un_sous_dossier(tmp_path):
    client = creer_client(tmp_path)
    assert cli.main(["init", "--cible", str(client / "src")]) == 0
    assert (client / "securegate.json").exists()


def test_init_est_repetable_et_conserve_la_configuration(tmp_path, capsys):
    client = creer_client(tmp_path)
    cli.main(["init", "--nom", "premier", "--cible", str(client)])
    capsys.readouterr()
    assert cli.main(["init", "--nom", "second", "--cible", str(client)]) == 0
    assert json.loads((client / "securegate.json").read_text())["nom"] == "premier"
    assert "déjà présent" in capsys.readouterr().out


def test_init_refuse_un_dossier_sans_git(tmp_path, capsys):
    client = creer_client(tmp_path, avec_git=False)
    assert cli.main(["init", "--cible", str(client)]) == 64
    assert "git init" in capsys.readouterr().out
    assert not (client / "securegate.json").exists()


def test_init_refuse_un_projet_sans_python(tmp_path, capsys):
    dossier = tmp_path / "web"; dossier.mkdir(); (dossier / "index.html").write_text("<p>x</p>")
    git(dossier, "init", "-q")
    assert cli.main(["init", "--cible", str(dossier)]) == 1
    assert "Python" in capsys.readouterr().out and not (dossier / "securegate.json").exists()


def test_init_refuse_securegate_lui_meme(capsys):
    if not (RACINE / ".git").exists():
        pytest.skip("pas de dépôt Git ici (image Docker : .git est exclu par .dockerignore)")
    assert cli.main(["init", "--cible", str(RACINE)]) == 64
    assert "install.sh" in capsys.readouterr().out


def test_init_respecte_les_hooks_existants(tmp_path, capsys):
    client = creer_client(tmp_path)
    (hooks_de(client) / "pre-commit").write_text("#!/bin/sh\necho 'mon hook'\n")
    assert cli.main(["init", "--cible", str(client)]) == 1
    assert "mon hook" in (hooks_de(client) / "pre-commit").read_text()
    assert not (client / "securegate.json").exists() and not (hooks_de(client) / "pre-push").exists()


def test_init_forcer_sauvegarde_puis_retirer_restaure(tmp_path):
    client = creer_client(tmp_path)
    (hooks_de(client) / "pre-commit").write_text("#!/bin/sh\necho 'mon hook'\n")
    assert cli.main(["init", "--forcer", "--cible", str(client)]) == 0
    assert (hooks_de(client) / ("pre-commit" + cli.SUFFIXE_SAUVEGARDE)).exists()
    assert cli.MARQUEUR_HOOK in (hooks_de(client) / "pre-commit").read_text()
    assert cli.main(["retirer", "--cible", str(client)]) == 0
    assert "mon hook" in (hooks_de(client) / "pre-commit").read_text()
    assert not (hooks_de(client) / "pre-push").exists()


def test_init_respecte_core_hookspath(tmp_path, capsys):
    client = creer_client(tmp_path)
    git(client, "config", "core.hooksPath", ".husky")
    assert cli.main(["init", "--cible", str(client)]) == 1
    assert ".husky" in capsys.readouterr().out and not (hooks_de(client) / "pre-commit").exists()


def test_init_configuration_existante_invalide(tmp_path, capsys):
    client = creer_client(tmp_path)
    (client / "securegate.json").write_text('{"sources": ["nexiste-pas"]}')
    assert cli.main(["init", "--cible", str(client)]) == 1
    assert "invalide" in capsys.readouterr().out and not (hooks_de(client) / "pre-commit").exists()


def test_chemin_du_moteur_avec_espaces_est_protege(tmp_path):
    moteur = tmp_path / "mon moteur; echo piraté"
    texte = cli.contenu_hook("pre-commit", moteur)
    assert "MOTEUR='%s'" % moteur in texte
    subprocess.run(["sh", "-n"], input=texte, text=True, check=True)  # syntaxe shell valide


def test_status_signale_les_hooks_manquants_puis_tout_va_bien(tmp_path, capsys):
    client = creer_client(tmp_path)
    assert cli.main(["status", "--cible", str(client)]) == 1
    assert "absent" in capsys.readouterr().out
    cli.main(["init", "--cible", str(client)])
    capsys.readouterr()
    assert cli.main(["status", "--cible", str(client)]) in (0, 1)  # 1 seulement si semgrep/bandit manquent ici
    sortie = capsys.readouterr().out
    assert "installé" in sortie and "sources" in sortie


def test_check_lance_la_chaine_sur_le_projet(isole, tmp_path, capsys):
    client = creer_client(tmp_path)
    (client / "src" / "c.py").write_text('password = "hunter2xx"\n')
    assert cli.main(["check", "--cible", str(client), "--stages", "3"]) == 20
    assert "src/c.py" in capsys.readouterr().out


# --- les hooks générés, avec un faux moteur ---------------------------------------------------

@pytest.fixture
def faux_moteur(tmp_path):
    moteur = tmp_path / "faux-moteur"
    (moteur / "pipeline").mkdir(parents=True)
    (moteur / "pipeline" / "devsecops.py").write_text(
        "import os, sys\nopen(os.environ['TRACE'], 'a').write('devsecops ' + ' '.join(sys.argv[1:]) + '\\n')\n"
        "sys.exit(int(os.environ.get('CODE_FAUX', '0')))\n")
    (moteur / "pipeline" / "journal.py").write_text(
        "import os, sys\nopen(os.environ['TRACE'], 'a').write('journal ' + ' '.join(sys.argv[1:]) + '\\n')\n")
    return moteur


def installer_hooks(client, moteur):
    for nom in cli.HOOKS:
        fichier = hooks_de(client) / nom
        fichier.write_text(cli.contenu_hook(nom, moteur))
        fichier.chmod(0o755)


def test_hook_pre_commit_bloque_quand_le_moteur_refuse(tmp_path, faux_moteur, monkeypatch):
    client = creer_client(tmp_path)
    trace = tmp_path / "trace.txt"
    monkeypatch.setenv("TRACE", str(trace))
    installer_hooks(client, faux_moteur)
    (client / "a.txt").write_text("a")
    git(client, "add", "a.txt")
    monkeypatch.setenv("CODE_FAUX", "20")
    refus = git(client, "commit", "-m", "refusé")
    assert refus.returncode != 0 and "COMMIT REFUSÉ" in refus.stdout + refus.stderr and git(client, "log", "--oneline").returncode != 0
    monkeypatch.setenv("CODE_FAUX", "0")
    assert git(client, "commit", "-m", "accepté").returncode == 0
    lignes = trace.read_text().splitlines()
    assert lignes[0].startswith("devsecops --cible %s --stages 3-5 --source pre-commit" % client.resolve())
    assert any(l.startswith("journal lier-commit --cible") for l in lignes)


def test_hook_pre_push_lance_la_chaine_complete(tmp_path, faux_moteur, monkeypatch):
    client = creer_client(tmp_path)
    trace = tmp_path / "trace.txt"
    monkeypatch.setenv("TRACE", str(trace))
    installer_hooks(client, faux_moteur)
    (client / "a.txt").write_text("a")
    git(client, "add", "a.txt"); git(client, "commit", "-qm", "c", "--no-verify")
    git(tmp_path, "init", "-q", "--bare", "distant.git")
    git(client, "remote", "add", "origin", str(tmp_path / "distant.git"))
    monkeypatch.setenv("CODE_FAUX", "30")
    refus = git(client, "push", "origin", "main")
    assert refus.returncode != 0 and "PUSH REFUSÉ" in refus.stdout + refus.stderr
    assert not (tmp_path / "distant.git" / "refs" / "heads" / "main").exists()
    monkeypatch.setenv("CODE_FAUX", "0")
    assert git(client, "push", "origin", "main").returncode == 0
    assert "--source pre-push" in trace.read_text() and "--stages" not in trace.read_text().splitlines()[-1]


def test_hook_moteur_introuvable_bloque_avec_un_message_clair(tmp_path, monkeypatch):
    client = creer_client(tmp_path)
    installer_hooks(client, tmp_path / "disparu")
    (client / "a.txt").write_text("a")
    git(client, "add", "a.txt")
    refus = git(client, "commit", "-m", "x")
    assert refus.returncode != 0 and "introuvable" in refus.stdout + refus.stderr


def test_hook_post_commit_ne_bloque_jamais(tmp_path, faux_moteur, monkeypatch):
    client = creer_client(tmp_path)
    monkeypatch.setenv("TRACE", str(tmp_path / "t.txt"))
    installer_hooks(client, tmp_path / "disparu")
    (client / "a.txt").write_text("a")
    git(client, "add", "a.txt")
    assert git(client, "commit", "-m", "x", "--no-verify").returncode == 0


# --- secrets hors des sources : racine du projet et fichiers .env ----------------------------

def test_secret_dans_un_env_ou_a_la_racine_est_bloque(isole, tmp_path, capsys):
    for fichier, contenu in ((".env", "DB_PASSWORD=hunter2-prod\n"), ("reglages.py", 'password = "azerty-prod-2026"\n'),
                             ("deploiement/.env.production", "API_KEY=abcdef123456\n")):
        client = creer_client(tmp_path, "client-" + fichier.replace("/", "-").replace(".", ""))
        (client / fichier).parent.mkdir(parents=True, exist_ok=True)
        (client / fichier).write_text(contenu)
        git(client, "add", "-f", "-A")
        devsecops.CIBLE, devsecops.CONFIG = devsecops.RACINE, None
        assert lancer(client, "--stages", "3") == 20
        assert fichier in capsys.readouterr().out


def test_env_ignore_par_git_modele_et_tests_ne_bloquent_pas(isole, tmp_path):
    client = creer_client(tmp_path)
    (client / ".gitignore").write_text(".env\n")
    (client / ".env").write_text("DB_PASSWORD=hunter2-prod\n")                 # gardé sur le poste : bonne pratique
    (client / ".env.example").write_text("DB_PASSWORD=mettre-ici-la-valeur\n")  # modèle à compléter
    (client / "tests" / "test_x.py").write_text('def test_x():\n    password = "faux-secret"\n')
    git(client, "add", "-A")
    assert lancer(client, "--stages", "3") == 0


def test_fichiers_sensibles_sans_git_ou_avec_tout_le_projet(isole, tmp_path, monkeypatch):
    monkeypatch.setattr(devsecops, "CIBLE", tmp_path)
    assert devsecops.fichiers_sensibles() == []
    monkeypatch.setattr(devsecops, "CONFIG", {"sources": ["."]})
    assert devsecops.fichiers_sensibles() == []
