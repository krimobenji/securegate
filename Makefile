PYTHON ?= python3
VENV   := .venv
PY     := $(VENV)/bin/python
SOURCES := app pipeline security dashboard scripts
export PATH := $(CURDIR)/$(VENV)/bin:$(PATH)

.DEFAULT_GOAL := help
.PHONY: help setup test coverage secrets bandit semgrep securite defect fix fix-all defects

help: ## Affiche cette aide
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-8s %s\n", $$1, $$2}'

setup: ## Crée l'environnement virtuel et installe les dépendances
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/pip install -r requirements-dev.txt

test: ## Lance les tests fonctionnels (pytest)
	$(PY) -m pytest -v

coverage: ## Tests avec couverture de code (seuil bloquant : 80 %)
	$(PY) -m pytest -q $(addprefix --cov=,$(SOURCES)) --cov-report=term-missing --cov-fail-under=80

secrets: ## Détecteur de secrets (bloquant)
	$(PY) security/secret_scan.py $(SOURCES)

bandit: ## Analyse Bandit, gravité MEDIUM et plus (bloquant)
	./scripts/run_bandit.sh $(SOURCES)

semgrep: ## Règles Semgrep maison (bloquant)
	./scripts/run_semgrep.sh $(SOURCES)

securite: secrets bandit semgrep ## Les trois contrôles de sécurité à la suite

defects: ## Liste les défauts du catalogue et leur état
	$(PY) scripts/defect.py list

defect: ## Injecte un défaut : make defect NAME=sqli
	$(PY) scripts/defect.py inject $(NAME)

fix: ## Corrige un défaut : make fix NAME=sqli
	$(PY) scripts/defect.py fix $(NAME)

fix-all: ## Remet le code sain (corrige tous les défauts)
	$(PY) scripts/defect.py fix-all

.PHONY: pipeline
pipeline: ## Chaine DevSecOps complete (ARGS="--keep-going")
	python3 pipeline/devsecops.py $(ARGS)

.PHONY: hooks unhooks
hooks: ## Active les hooks Git SecureGate
	sh scripts/install_hooks.sh

unhooks: ## Desactive les hooks Git SecureGate
	git config --unset core.hooksPath
	@echo "Hooks desactives."

.PHONY: install doctor
install: ## Installation en une commande (venv, dependances, hooks)
	sh scripts/install.sh

doctor: ## Diagnostic de l environnement
	python3 scripts/doctor.py

.PHONY: demo
demo: ## Demonstration automatique (commits et pushs refuses puis acceptes)
	python3 scripts/demo.py $(ARGS)

.PHONY: docker-pipeline docker-up docker-down
docker-pipeline: ## Chaine SecureGate dans un conteneur (rien a installer)
	python3 scripts/docker_pipeline.py

docker-up: ## Lance lapplication dans Docker (http://127.0.0.1:5000)
	docker compose up -d --build app

docker-down: ## Arrete lapplication Docker
	docker compose down

.PHONY: journal
journal: ## Affiche les derniers controles enregistres
	python3 pipeline/journal.py lister $(ARGS)

.PHONY: dashboard
dashboard: ## Tableau de bord web (http://127.0.0.1:8080)
	python3 -m dashboard

.PHONY: dashboard-demo
dashboard-demo: ## Tableau de bord avec donnees fictives (pour la demo)
	python3 -m dashboard --demo

.PHONY: serveur jeton connecter sync
serveur: ## Serveur central de l equipe (export SECUREGATE_MOT_DE_PASSE avant)
	python3 -m dashboard --serveur

jeton: ## Cree un jeton pour une machine : make jeton NOM="Prenom Nom"
	python3 -m dashboard jeton creer "$(NOM)"

connecter: ## Relie ce poste au serveur : make connecter URL=http://IP:8080
	python3 pipeline/synchro.py connecter --url "$(URL)"

sync: ## Envoie maintenant les evenements en attente
	python3 pipeline/synchro.py envoyer

.PHONY: sbom
sbom: ## Inventaire des dependances (SBOM CycloneDX) dans rapports/sbom/
	python3 scripts/sbom.py

.PHONY: supplychain
supplychain: ## Paquets suspects : OSV, PyPI, typosquatting, imports non declares (Internet requis)
	python3 scripts/supplychain.py

.PHONY: owasp
owasp: ## Verifie les regles OWASP (chaque regle a ses cas qui doivent et ne doivent pas etre signales)
	python3 -m pytest -q tests/test_owasp.py

.PHONY: cli
cli: ## Installe la commande securegate (utilisable dans tous les projets)
	sh scripts/install_cli.sh

.PHONY: exemples
exemples: ## Controle les deux projets d'exemple (un sain, un avec des defauts)
	python3 -m pytest -q tests/test_exemples.py

.PHONY: simulation
simulation: ## Client fictif : 1 chef de projet, 3 developpeurs, 7 scenes (ARGS="--pause" ou "--recommencer")
	python3 scripts/simulation.py jouer $(ARGS)

.PHONY: live chef dev
PYTHON_LIVE := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
live: ## Demo en direct, terminal 1 : serveur + tableau de bord vide (ARGS=--recommencer pour repartir de zero)
	@$(PYTHON_LIVE) scripts/live.py demarrer $(ARGS)
chef: ## Demo en direct, terminal 2 : le poste du chef de projet (NOM="Prenom" facultatif)
	@$(PYTHON_LIVE) scripts/live.py poste --chef "$(NOM)"
dev: ## Demo en direct, terminaux suivants : un poste de developpeur (NOM=Omar)
	@$(PYTHON_LIVE) scripts/live.py poste "$(NOM)"
