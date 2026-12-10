#!/bin/sh
# Active les hooks SecureGate pour ce clone du dépôt.
cd "$(git rev-parse --show-toplevel)" || exit 1
chmod +x hooks/pre-commit hooks/pre-push hooks/post-commit
git config core.hooksPath hooks
echo "Hooks SecureGate activés : pre-commit (contrôle rapide) et pre-push (chaîne complète)."
