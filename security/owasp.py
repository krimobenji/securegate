"""Catalogue OWASP Top 10 (2025) de SecureGate : noms, niveau de couverture, et classement des règles par catégorie.

Chaque alerte (Bandit, secrets, Semgrep, dépendances) est rattachée à une catégorie A01..A10, pour que le
développeur comprenne *quel risque* il court, pas seulement quelle ligne est en cause.
"""
import re

ANNEE = "2025"
MOTIF_CODE = re.compile(r"^A(0[1-9]|10)$")

# couverture : "couverte" (détection fiable), "partielle" (une partie seulement), "documentaire" (contrôle de documents)
CATEGORIES = {
    "A01": {"nom": "Contrôle d'accès défaillant", "couverture": "partielle",
            "detecte": "routes sensibles sans authentification, donnée de la requête utilisée comme chemin de fichier "
                       "ou comme adresse de redirection",
            "limite": "ne vérifie pas qu'un utilisateur ne lit que ses propres données (IDOR) : à revoir à la main"},
    "A02": {"nom": "Mauvaise configuration de sécurité", "couverture": "couverte",
            "detecte": "mode debug actif, clé secrète écrite dans le code, cookies sans protection, CORS ouvert à tous",
            "limite": "ne voit pas la configuration hors du code (serveur, cloud, Docker)"},
    "A03": {"nom": "Défaillances de la chaîne d'approvisionnement logicielle", "couverture": "partielle",
            "detecte": "dépendances non épinglées, sources de paquets non sécurisées, installation de paquets à l'exécution, "
                       "bibliothèque importée mais non déclarée, nom de paquet imitant un paquet connu (typosquatting) ; "
                       "en CI : vulnérabilités connues (Trivy), paquets malveillants ou retirés (OSV, PyPI), versions trop récentes",
            "limite": "les contrôles qui interrogent Internet (Trivy, OSV, PyPI) ne tournent qu'en CI, pas dans les hooks Git ; "
                      "une faille encore inconnue du public n'est évidemment pas détectée"},
    "A04": {"nom": "Défaillances cryptographiques", "couverture": "couverte",
            "detecte": "hachage faible, nombres aléatoires non sûrs pour des secrets, chiffrement obsolète, TLS désactivé",
            "limite": "ne juge pas la qualité globale d'une conception cryptographique"},
    "A05": {"nom": "Injection", "couverture": "couverte",
            "detecte": "SQL construit par concaténation, commandes shell, eval/exec, HTML non échappé, "
                       "donnée de la requête qui atteint une exécution",
            "limite": "suit les données dans une fonction seulement, pas à travers tout le programme"},
    "A06": {"nom": "Conception non sécurisée", "couverture": "documentaire",
            "detecte": "présence d'un document de modèle de menaces",
            "limite": "un outil ne peut pas juger l'architecture : on contrôle seulement qu'elle a été réfléchie"},
    "A07": {"nom": "Défaillances d'authentification", "couverture": "partielle",
            "detecte": "mots de passe et jetons écrits en clair, jetons JWT non vérifiés, comparaison non sûre de secrets",
            "limite": "ne teste pas la solidité d'un parcours de connexion (blocage après échecs, expiration)"},
    "A08": {"nom": "Défaillances d'intégrité des logiciels et des données", "couverture": "couverte",
            "detecte": "désérialisation dangereuse (pickle, yaml), code téléchargé puis exécuté",
            "limite": "ne vérifie pas les signatures des mises à jour ni de l'intégration continue"},
    "A09": {"nom": "Défaillances de journalisation et d'alerte", "couverture": "partielle",
            "detecte": "secrets écrits dans les journaux, journalisation désactivée",
            "limite": "ne peut pas savoir si les événements importants sont journalisés ni si quelqu'un est alerté"},
    "A10": {"nom": "Mauvaise gestion des conditions exceptionnelles", "couverture": "couverte",
            "detecte": "erreurs avalées en silence, détail technique renvoyé à l'utilisateur, échec « ouvert »",
            "limite": "ne détecte pas les cas d'erreur jamais prévus"},
}

LIBELLES_COUVERTURE = {"couverte": "Couverte", "partielle": "Partielle", "documentaire": "Documentaire"}

# Règles qui ne portent pas leur catégorie dans leurs métadonnées : outils tiers et anciennes règles SecureGate.
CATEGORIE_DES_REGLES = {
    # règles SecureGate historiques
    "securegate-sql-concatenation": "A05", "securegate-sql-fstring": "A05",
    "mot-de-passe-en-clair": "A07", "cle-ou-jeton-en-clair": "A07", "cle-privee": "A04",
    "secret-dans-fichier-env": "A02",
    # Bandit : identifiant de test -> catégorie
    "B608": "A05", "B602": "A05", "B604": "A05", "B605": "A05", "B606": "A05", "B607": "A05", "B609": "A05",
    "B307": "A05", "B102": "A05", "B610": "A05", "B611": "A05", "B701": "A05", "B702": "A05", "B703": "A05",
    "B704": "A05", "B201": "A02", "B104": "A02", "B324": "A04", "B303": "A04", "B304": "A04", "B305": "A04",
    "B311": "A04", "B501": "A04", "B502": "A04", "B503": "A04", "B504": "A04", "B505": "A04", "B323": "A04",
    "B105": "A07", "B106": "A07", "B107": "A07", "B103": "A01", "B108": "A01", "B301": "A08", "B302": "A08",
    "B506": "A08", "B110": "A10", "B112": "A10",
}


def code_valide(code):
    return isinstance(code, str) and bool(MOTIF_CODE.match(code))


def categorie_de(regle, metadonnees=None):
    """Code de catégorie (« A05 ») d'une règle, ou « » si elle n'est pas classée."""
    declare = (metadonnees or {}).get("owasp")
    if isinstance(declare, str) and code_valide(declare[:3]):
        return declare[:3]
    return CATEGORIE_DES_REGLES.get(regle, "")


def libelle(code):
    """« A05:2025 Injection », ou « » si le code est inconnu."""
    if code in CATEGORIES:
        return "%s:%s %s" % (code, ANNEE, CATEGORIES[code]["nom"])
    return ""
