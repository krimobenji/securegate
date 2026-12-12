# Modèle de menaces (exemple)

- **À protéger** : le catalogue des produits et la clé d'API de la boutique.
- **Attaquants possibles** : un visiteur qui forge des requêtes ; une fuite du dépôt de code.
- **Protections** : requêtes SQL paramétrées (`panier.py`), clé lue dans l'environnement, tests automatiques de l'injection.
