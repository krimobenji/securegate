# Modèle de menaces de suivi-colis

| À protéger | Attaquant possible | Protection prévue |
|---|---|---|
| Adresses et téléphones des clients | un visiteur qui essaie des références au hasard | références longues et imprévisibles, aucune donnée personnelle dans la réponse publique |
| Base de données | un visiteur qui glisse du SQL dans une référence | requêtes paramétrées uniquement |
| Clé du service SMS | quelqu'un qui lit le dépôt Git | clé lue dans l'environnement, jamais dans le code |
| Code livré | un développeur pressé, une bibliothèque piégée | SecureGate sur chaque poste et sur GitHub, revue du chef de projet |
