# Démo en direct devant le jury

Chaque personne a son terminal. Le tableau de bord est **vide** au départ : il ne montre que les commits et les pushs réellement tapés.
Aucune connexion Internet n'est nécessaire.

Ce qui est réel : les commits, les pushs, les contrôles, les refus, les heures. Ce qui est joué : les prénoms, et les fautes préparées
(du vrai code fautif). Vous pouvez aussi écrire votre propre code, ou laisser le jury en écrire.

## Installation de la scène (avant l'arrivée du jury)

Ouvrez 4 terminaux Ubuntu. Dans chacun, commencez par `cd ~/securegate`.

| Terminal | Commande | Rôle |
|---|---|---|
| 1 | `make live ARGS=--recommencer` | serveur Git de l'équipe, tableau de bord, fil en direct |
| 2 | `make chef NOM=Abdelkrim` | le chef de projet |
| 3 | `make dev NOM=Omar` | un développeur (après le premier push du chef) |
| 4 | `make dev NOM=Salma` | une développeuse (après le premier push du chef) |

Ouvrez l'adresse affichée par le terminal 1 (utilisateur `chef`, mot de passe affiché). Placez le navigateur à côté des terminaux.
Pour choisir le mot de passe : `export SECUREGATE_MOT_DE_PASSE='...'` avant `make live` (8 caractères au moins).

## Le déroulé (6 à 8 minutes)

**1. Le chef met le projet sous contrôle.** Le tableau de bord est à zéro. Terminal 2 :
```bash
git add -A && git commit -m "Projet suivi-colis"
git push
```
Trois lignes vertes arrivent : Commit, Push, Serveur. Ouvrez maintenant les terminaux 3 et 4.

**2. Omar écrit une injection SQL.** Terminal 3 :
```bash
tache recherche
cat suivi/recherche.py                      # montrer la ligne fautive
git add -A
git commit -m "feat: recherche par ville"   # REFUSÉ, code 30 : la bannière devient rouge
corriger recherche
git add -A
git commit -m "feat: recherche par ville"   # accepté
git push                                    # accepté par le poste, puis par le serveur
```

**3. Salma triche.** Terminal 4 :
```bash
tache sauvegarde
git add -A
git commit --no-verify -m "feat: sauvegarde de nuit"   # passe, mais noté « Sans contrôle »
git push --no-verify                                   # REFUSÉ par le serveur, code 20
corriger sauvegarde
git add -A
git commit --amend --no-edit
git push                                               # accepté
```

**4. Le chef décide.** Dans le navigateur : pages **Machines** (qui a eu des refus, qui a contourné), **Analyse** et **OWASP**. Terminal 2 :
```bash
fusionner                       # branches acceptées par le serveur
fusionner omar/recherche        # entre dans main, après un nouveau contrôle
```

**5. Le jury essaie.** Proposez un prénom et un clavier : `make dev NOM=Jury`, puis :
```bash
git switch -c essai
nano suivi/essai.py             # par exemple : password = "azerty-admin-2024"
git add -A && git commit -m "essai du jury"
```

## Les autres tâches

`taches` affiche la liste dans un terminal de développeur.

| Tâche | Faute | Refusée où | Code |
|---|---|---|---|
| `horaires` | aucune | – | – |
| `notifications` | clé d'API dans le code | commit | 20 |
| `recherche` | injection SQL | commit | 30 |
| `tarif` | trace d'erreur montrée au visiteur (OWASP A10) | commit | 40 |
| `partenaire` | bibliothèque « reqeusts » (OWASP A03) | commit | 40 |
| `remise` | erreur de calcul, un test échoue | push | 10 |
| `sauvegarde` | mot de passe et `--no-verify` | serveur | 20 |

## Bon à savoir

- **Répéter** : `make live ARGS=--recommencer` efface la démo précédente et repart de zéro. Refaites-le juste avant le jury, puis rouvrez les postes.
- **Fermer** : `exit` dans un poste, Ctrl+C dans le terminal 1. `make live` reprend la démo avec ses contrôles déjà enregistrés.
- **Durée** : un commit prend quelques secondes ; un push davantage, car il est contrôlé sur le poste puis sur le serveur.
- **« Pourquoi deux contrôles au push ? »** Celui du poste aide le développeur et peut être contourné. Celui du serveur décide.
- **« Et sur GitHub ? »** GitHub n'autorise pas de hook `pre-receive` sur github.com. Le push arrive donc, et c'est la Pull Request qui est bloquée
  par GitHub Actions et la protection de `main` (voir `docs/simulation_client.md`, partie B).
- **Un secret effacé dans un second commit** reste dans l'historique : le serveur contrôle aussi les commits intermédiaires et refuse.
- Tout est dans `~/securegate-live`. Votre vrai journal SecureGate n'est pas touché.
