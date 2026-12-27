# Recette du Sprint 7 : contrôle complet, workflow client, simulation

À exécuter par le binôme. Les cases « Résultat obtenu » se remplissent au fil des exécutions.

## Pourquoi ce sprint

Une relecture complète du code avant le rapport a trouvé cinq défauts dans la version `v0.8-sprint6` :

| Défaut trouvé | Conséquence | Correction |
|---|---|---|
| SecureGate ne s'analysait que sur `app/` | un secret dans `scripts/` ou `pipeline/` passait | les cinq dossiers de code sont analysés, un test interdit d'en oublier un |
| `.env` et fichiers à la racine non lus | un `.env` commité chez un client passait | l'étape 3 lit aussi ces fichiers quand Git les suit |
| `securegate init` n'installait que des hooks locaux | chez un client, `--no-verify` suffisait à tout éviter | un workflow GitHub Actions est créé |
| `make docker-pipeline` refusait un code sain | un test supposait un dépôt Git, absent de l'image | le test est ignoré dans l'image |
| Premier commit d'un dépôt neuf noté « sans contrôle » | faux contournement dans le tableau de bord | la branche est reconnue avant le premier commit |

## Tests

| Test | Scénario | Résultat attendu | Résultat obtenu | Preuve |
|---|---|---|---|---|
| RT-24 | Secret dans `scripts/`, puis `make pipeline ARGS="--stages 3-5"` | BLOQUÉE, étape 3, code 20, fichier `scripts/…` cité | À exécuter | RT24_secret_hors_app.txt |
| RT-25 | `securegate init` sur le projet client | `securegate.json`, 3 hooks et `.github/workflows/securegate.yml` créés | À exécuter | RT25_init_client.txt |
| RT-26 | `make simulation` | 32/32 vérifications conformes ; tableau de bord : refus par développeur, 1 « sans contrôle » chez Omar | À exécuter | RT26_simulation.txt, RT26_dashboard_evenements.png, RT26_dashboard_machines.png |
| RT-27 | Vrai dépôt GitHub du client : secret poussé avec `--no-verify`, Pull Request vers `main` | Contrôle `SecureGate` rouge, fusion impossible ; vert après correction | À exécuter | RT27_client_pr_bloquee.png, RT27_client_pr_verte.png |
| RT-28 | `make docker-pipeline` sur le code sain | LIVRAISON AUTORISÉE dans le conteneur | À exécuter | RT28_docker_sain.txt |
| RT-29 | Démo en direct : `make live`, `make chef`, deux `make dev` | Tableau de bord vide au départ ; chaque commit et push apparaît sans recharger la page ; push `--no-verify` d'un secret refusé par le serveur (code 20) | À exécuter | RT29_vide.png, RT29_refus_direct.png, RT29_serveur_refuse.png, RT29_machines.png |

## Procédures

**RT-24.**
```bash
printf 'password = "azerty-admin-2024"\n' > scripts/essai_secret.py
make pipeline ARGS="--stages 3-5"      # attendu : BLOQUÉE, code 20
rm scripts/essai_secret.py
```

**RT-25, RT-26 et RT-27** : voir `docs/simulation_client.md`. **RT-29** : voir `docs/demo_live.md`.

## Limites connues
- Dans la démo en direct, le serveur Git et tous les postes sont sur le même ordinateur, avec un seul compte : le hook `pre-receive` montre le
  principe d'un contrôle côté serveur, il ne protège pas contre quelqu'un qui modifierait ce dossier. Sur GitHub, ce rôle est tenu par Actions.
- Dans la simulation automatique, le contrôle « GitHub » est rejoué en local sur une copie neuve. RT-27 le montre sur le vrai GitHub.
- Le workflow client installe `requirements.txt` et `requirements-dev.txt`. Un projet Poetry ou `pyproject.toml` doit adapter cette étape.
- La protection de la branche principale se règle à la main sur GitHub : `securegate init` ne peut pas le faire.
- Le test complet de la simulation (30 s) tourne sur GitHub Actions, pas à chaque push local (`SECUREGATE_TESTS_LONGS=1` pour le lancer).
