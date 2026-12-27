#!/usr/bin/env bash
# Analyse Bandit : gravité MEDIUM et plus.
# Code de retour : 0 si aucune alerte, 1 sinon.
if [ $# -eq 0 ]; then set -- app pipeline security dashboard scripts; fi
exec bandit -r "$@" -ll -q

