# Guide du chef de projet : déployer SecureGate sur l'équipe

SecureGate contrôle chaque commit et chaque push **sur le poste de chaque développeur**, puis envoie le résultat
à un **serveur central** que vous consultez dans un navigateur.

```
 PC de Sara ──┐                      ┌───────────────────────────┐
 PC de Youssef ┼── résultats (jeton) ─▶  Serveur central SecureGate │◀── vous (navigateur, mot de passe)
 PC de Nadia ──┘                      └───────────────────────────┘
```

## 1. Sur le poste qui sert de serveur (une seule fois)

```bash
git clone https://github.com/krimobenji/securegate.git && cd securegate
sh scripts/install.sh
export SECUREGATE_MOT_DE_PASSE='un-mot-de-passe-solide'   # 8 caractères minimum
make serveur                                               # écoute sur le port 8080
```
Tableau de bord : `http://<adresse-du-serveur>:8080` (utilisateur : `chef`).

## 2. Un jeton par collaborateur

```bash
make jeton NOM="Sara K."          # affiche un jeton : à transmettre en privé, il ne sera plus affiché
python3 -m dashboard jeton lister
python3 -m dashboard jeton revoquer 2     # départ d'un collaborateur, jeton perdu
```

## 3. Sur chaque poste de développeur (une seule fois)

```bash
git clone https://github.com/krimobenji/securegate.git && cd securegate
sh scripts/install.sh
make connecter URL=http://<adresse-du-serveur>:8080     # demande le jeton, teste la connexion
```
Le jeton est enregistré dans `~/.securegate/client.json` (lisible par l'utilisateur seul).

## 4. Ce que vous voyez

| Page | Usage |
|---|---|
| Événements | chaque commit / push / Docker accepté ou refusé, avec le détail |
| Analyse | défauts fréquents, évolution, taux de refus par développeur |
| **Machines** | qui envoie, qui est **silencieux** depuis 4 jours ou plus, jetons révoqués |
| Rapport / CSV | pour les comités, les audits, la soutenance |

## 5. Fonctionnement hors ligne

Si le serveur est injoignable, le commit et le push continuent normalement : les résultats restent dans le journal
du poste et sont envoyés au contrôle suivant (ou avec `make sync`). Rien n'est perdu, rien n'est bloqué.

## 6. Limites à connaître (honnêteté)

- Un développeur peut **contourner** les hooks locaux (`--no-verify`, hooks supprimés). SecureGate le **détecte** quand le
  commit a lieu (« Sans contrôle ») et la page *Machines* signale les postes silencieux, mais il ne peut pas l'empêcher
  à 100 % sur un poste que l'utilisateur contrôle. Pour un blocage garanti, rendez obligatoire le contrôle GitHub créé par `securegate init`
  (voir « Rendre le contrôle non contournable » dans `docs/guide_client.md`).
- La liaison est en **HTTP non chiffré** : réseau local ou VPN, ou serveur placé derrière un proxy HTTPS.
- Le serveur de développement Flask convient à une équipe de quelques personnes, pas à un déploiement public.
