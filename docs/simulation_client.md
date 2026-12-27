# Simulation client : jouer le chef de projet et les développeurs

L'entreprise fictive **suivi-colis** développe une API en Python. Elle ne connaît pas SecureGate : on le branche sur son projet.

| Personnage | Rôle |
|---|---|
| Karim | chef de projet : met SecureGate en place, regarde le tableau de bord, accepte les Pull Requests |
| Salma | développeuse soigneuse, qui se trompe une fois |
| Yassine | développeur pressé |
| Omar | développeur qui finit par tricher |

## Partie A : l'histoire automatique (environ 3 minutes)

```bash
cd ~/securegate && source .venv/bin/activate
make simulation ARGS="--pause"          # Entrée avant chaque scène
```

À la fin, la commande affiche l'adresse, l'utilisateur (`chef`) et le mot de passe du tableau de bord. Il reste ouvert jusqu'à la touche Entrée.
Pour rejouer : `make simulation ARGS="--pause --recommencer"`. Tout est dans `~/simulation-suivi-colis` ; votre vrai journal n'est pas touché.

| Scène | Qui | Faute | Arrêtée où | Code |
|---|---|---|---|---|
| horaires | Salma | aucune | – | 0 |
| notifications | Yassine | clé SMS dans le code | commit | 20 |
| recherche | Omar | injection SQL | commit | 30 |
| tarif | Salma | trace d'erreur montrée au visiteur | commit | 40 |
| remise | Yassine | `>` au lieu de `>=` | push | 10 |
| partenaire | Omar | `reqeusts` au lieu de `requests` | commit | 40 |
| sauvegarde | Omar | mot de passe + `--no-verify` | serveur | 20 |

## Partie B : jouer les rôles à la main, avec un vrai GitHub

### 1. Karim crée le projet et branche SecureGate
```bash
cd ~/securegate && git switch main && git pull && make cli
python3 scripts/simulation.py preparer ~/suivi-colis
cd ~/suivi-colis
git add -A && git commit -m "Projet suivi-colis sous contrôle SecureGate"
```
Sur GitHub, créez un dépôt **public** et **vide** nommé `suivi-colis`, puis :
```bash
git remote add origin https://github.com/<votre-compte>/suivi-colis.git
git push -u origin main
```
Attendez le premier run vert dans l'onglet **Actions**.

### 2. Karim protège la branche principale
**Settings > Rules > Rulesets > New branch ruleset** : nom `protection-main`, statut *Active*, liste de contournement vide, cible *Default branch*,
*Require a pull request* (0 approbation), *Require status checks* avec le contrôle **`SecureGate`**.

### 3. Yassine écrit une clé dans le code
```bash
git config user.name "Yassine"
git switch -c yassine/notifications
python3 ~/securegate/scripts/simulation.py faute notifications .
git add -A && git commit -m "feat: SMS de livraison"            # REFUSÉ, code 20
python3 ~/securegate/scripts/simulation.py corriger notifications .
git add -A && git commit -m "feat: SMS de livraison"            # accepté
git push -u origin yassine/notifications                         # puis Pull Request, contrôle vert, fusion
```

### 4. Omar triche
```bash
git switch main && git pull
git config user.name "Omar"
git switch -c omar/sauvegarde
python3 ~/securegate/scripts/simulation.py faute sauvegarde .
git add -A && git commit --no-verify -m "feat: sauvegarde de nuit"   # passe, mais noté « sans contrôle »
git push --no-verify -u origin omar/sauvegarde                       # passe aussi
```
Ouvrez la Pull Request : le contrôle `SecureGate` est **rouge**, le bouton de fusion est bloqué. Le mot de passe est fictif : le pousser est sans risque.
```bash
python3 ~/securegate/scripts/simulation.py corriger sauvegarde .
git add -A && git commit -m "fix: secret lu dans l'environnement" && git push
```
Le contrôle passe au vert, la fusion redevient possible.

> Dans la vraie vie, corriger ne suffit pas : le secret reste dans l'historique Git. Il faut le **changer** immédiatement.

### 5. Karim regarde
```bash
cd ~/securegate && make dashboard      # http://127.0.0.1:8080, filtre Projet : suivi-colis
```

Les autres scènes se jouent de la même façon (`python3 scripts/simulation.py lister`). Pour la scène `partenaire`, **n'installez jamais**
le paquet mal orthographié : SecureGate lit seulement son nom.
