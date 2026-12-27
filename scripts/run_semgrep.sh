#!/usr/bin/env bash
# Lance les règles Semgrep de SecureGate.
# Code de retour : 0 si aucune alerte grave, 1 si une règle de gravité haute est enfreinte (les avertissements
# de gravité moyenne sont ignorés ici : la chaîne complète « make pipeline » les affiche).
CIBLES=("$@")
if [ ${#CIBLES[@]} -eq 0 ]; then
  CIBLES=(app pipeline security dashboard scripts)
fi
exec semgrep \
  --config security/semgrep \
  --severity ERROR \
  --metrics=off \
  --disable-version-check \
  --error \
  --quiet \
  "${CIBLES[@]}"
