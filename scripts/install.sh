#!/bin/sh
# SecureGate : installation en une commande (étape 1 sur 2).
cd "$(dirname "$0")/.." || exit 1
echo "SecureGate : installation (étape 1 sur 2)"

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERREUR : python3 est introuvable. Sous Ubuntu : sudo apt install python3 python3-venv"
    exit 2
fi

if [ ! -x .venv/bin/python ]; then
    echo "[1/4] Création de l'environnement virtuel .venv"
    if ! python3 -m venv .venv; then
        echo "ERREUR : création du .venv impossible. Sous Ubuntu : sudo apt install python3-venv"
        rm -rf .venv
        exit 2
    fi
else
    echo "[1/4] Environnement virtuel déjà présent"
fi

echo "[2/4] Installation des dépendances (1 à 3 minutes la première fois)"
if ! .venv/bin/python -m pip install --quiet -r requirements.txt -r requirements-dev.txt; then
    echo "ERREUR : installation des dépendances impossible (connexion internet ?)."
    exit 2
fi

echo "[3/4] Activation des hooks Git"
if [ -d .git ]; then
    sh scripts/install_hooks.sh
else
    echo "ATTENTION : ce dossier n'est pas un dépôt Git (hooks non activés)."
fi

echo "[4/4] Diagnostic"
.venv/bin/python scripts/doctor.py
CODE=$?
if [ "$CODE" -eq 0 ]; then
    echo ""
    echo "Installation terminée. Étape 2 sur 2 : lancez « make pipeline »."
    echo "Ensuite, chaque git commit et git push sera contrôlé automatiquement."
fi
exit $CODE
