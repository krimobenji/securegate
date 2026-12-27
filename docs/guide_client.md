# Guide client : contrôler votre projet Python avec SecureGate

SecureGate vérifie votre code **avant chaque commit et chaque push** et refuse la livraison si quelque chose
de dangereux est détecté (mot de passe en clair, injection SQL, test cassé...). Il explique quoi corriger.

## Ce qu'il faut

- Un projet **Python** versionné avec **Git**.
- SecureGate installé une seule fois sur votre poste (`sh scripts/install.sh` dans le dossier SecureGate).

## En 5 étapes

**1. Installer la commande (une seule fois par poste)**
```bash
cd ~/securegate && make cli
```

**2. Aller dans votre projet**
```bash
cd ~/mon-projet
```

**3. Brancher SecureGate**
```bash
securegate init
```
Cela crée `securegate.json` et `.github/workflows/securegate.yml` (à commiter tous les deux : toute l'équipe contrôle la même chose),
et installe les contrôles Git. Les hooks ne voyagent pas avec `git clone` : chaque développeur lance `securegate init` une fois.

**4. Premier contrôle, sans rien commiter**
```bash
securegate check
```

**5. Travailler normalement**
`git commit` et `git push` sont contrôlés automatiquement. Si c'est refusé, le message indique le fichier, la ligne,
la règle et comment corriger. Corrigez, puis recommencez.

## Rendre le contrôle non contournable (GitHub)

Les hooks tournent sur le poste du développeur : `--no-verify` les évite. Pour fermer cette porte, une seule fois sur GitHub :

1. Poussez le projet avec son fichier `.github/workflows/securegate.yml`, et attendez un premier run vert (onglet **Actions**).
2. **Settings > Rules > Rulesets > New branch ruleset** : statut *Active*, liste de contournement vide, cible *Default branch*.
3. Cochez *Require a pull request before merging* et *Require status checks to pass*, puis ajoutez le contrôle **`SecureGate`**.

Dès lors, un code refusé ne peut plus entrer dans la branche principale, même poussé avec `--no-verify`.
Le workflow utilise une version de SecureGate fixée par son numéro de commit. Pour la mettre à jour : `git pull` dans le dossier SecureGate,
puis `securegate init --forcer` dans votre projet (attention : `securegate.json` est aussi régénéré, comparez avec `git diff`).

## Essayer d'abord sur les exemples

Avant de brancher SecureGate sur votre vrai projet, copiez un exemple hors du dépôt SecureGate et contrôlez-le :

```bash
cp -r ~/securegate/examples/projet-defauts ~/essai && cd ~/essai
git init && git add -A && git commit -q -m "essai" --no-verify
securegate check            # BLOQUÉE : mot de passe en clair (code 20)
```

Supprimez la ligne `admin_password = ...` dans `src/annuaire/contacts.py`, relancez `securegate check` : le blocage
suivant apparaît (injection SQL, code 30). Le projet `projet-sain` est autorisé du premier coup.

## Le fichier securegate.json

```json
{
  "version": 1,
  "nom": "boutique-api",
  "sources": ["src"],
  "tests": { "commande": "{python} -m pytest -q", "couverture_min": null },
  "demarrage": null
}
```

| Clé | Rôle |
|---|---|
| `nom` | nom affiché dans le tableau de bord du chef de projet (le même pour toute l'équipe) |
| `sources` | dossiers de code à analyser (secrets, Bandit, Semgrep). Les fichiers de la racine et les `.env` suivis par Git sont toujours lus pour les secrets |
| `tests` | commande de tests ; `null` si le projet n'a pas de tests ; `couverture_min` (ex. 80) exige une couverture |
| `demarrage` | pour vérifier que l'application démarre : `{ "commande": "{python} app.py --port {port}", "chemin": "/health" }` |

`{python}` est l'interpréteur du projet (son `.venv` s'il existe) et `{port}` un port libre choisi par SecureGate.

## Contrôles OWASP : ce qui bloque, ce qui avertit

L'étape 5 range chaque alerte dans une catégorie de l'OWASP Top 10 (2025) et affiche la ligne `OWASP : A05:2025 Injection`.

- Les alertes de gravité **haute** (ex. `debug=True`, injection, `pickle`) **bloquent** la livraison.
- Les alertes de gravité **moyenne** (ex. dépendance sans version exacte, erreur avalée) s'affichent en **avertissements** et ne bloquent pas.
- Pour tout bloquer, ou écarter une règle qui se trompe, éditez `securegate.json` et commitez-le (toute l'équipe applique la même règle) :

```json
"owasp": {"niveau": "moyenne", "ignorer": ["securegate-owasp-a10-erreur-avalee"]}
```

- Pour une seule ligne assumée, écrivez au-dessus : `# nosemgrep: securegate-owasp-a10-erreur-avalee (raison)`.
- Ajoutez `docs/modele_menaces.md` (les données à protéger, les attaquants possibles, les protections) pour supprimer l'avertissement A06.

## Étapes non applicables

Sans tests ou sans commande de démarrage, les étapes 1 et 2 sont affichées **« NON APPLICABLE »** : elles n'ont pas été
vérifiées, et le tableau de bord le montre. Ajoutez des tests : c'est la meilleure protection.

## Commandes utiles

| Commande | Rôle |
|---|---|
| `securegate status` | voir ce qui est installé et ce qui manque |
| `securegate check --keep-going` | lister **tous** les problèmes d'un coup |
| `securegate retirer` | enlever les contrôles de ce projet |
| `securegate init --forcer` | réinstaller (vos anciens hooks sont sauvegardés) |

## Limites à connaître

- Seuls les projets **Python** sont contrôlés pour l'instant.
- Si le projet utilise déjà des hooks personnalisés (`core.hooksPath`, husky...), SecureGate ne les modifie pas.
- `git commit --no-verify` contourne les contrôles locaux : SecureGate le **détecte** et le signale au chef de projet,
  mais ne peut pas l'empêcher sur son poste. C'est le contrôle GitHub, rendu obligatoire, qui bloque.
- `securegate.json` contient des commandes exécutées sur votre poste (comme les tests du projet) : ne l'acceptez que
  de dépôts de confiance.
