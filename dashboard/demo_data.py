"""Données fictives pour présenter le tableau de bord (base séparée : le vrai journal n'est jamais touché)."""
import random
from datetime import datetime, timedelta
from pathlib import Path

from pipeline import journal

DEVELOPPEURS = ["Amine B.", "Sara K.", "Youssef M.", "Nadia E."]
PROJETS = {"boutique-api": ["main", "feature/panier", "fix/paiement"], "portail-rh": ["main", "dev", "feature/conges"]}
MESSAGES = ["feat: ajout du panier", "fix: calcul de la TVA", "refactor: service commande", "docs: guide d'installation",
            "feat: export PDF", "fix: validation du formulaire", "test: cas limites paiement", "chore: mise à jour des dépendances",
            "feat: filtre par date", "fix: erreur 500 à l'inscription"]
ETAPES = [(1, "Tests fonctionnels", 10), (2, "Démarrage de l'application", 15), (3, "Détection de secrets", 20),
          (4, "Analyse Bandit", 30), (5, "Règles Semgrep", 40)]
DEFAUTS = {
    3: [("app/config.py", 5, "mot-de-passe-en-clair", "secret écrit en clair dans le code"),
        ("app/paiement.py", 12, "cle-api-en-clair", "clé d'API écrite en clair")],
    4: [("app/repository.py", 21, "B608", "requête SQL construite par concaténation"),
        ("app/securite.py", 9, "B324", "algorithme de hachage faible")],
    5: [("app/vues.py", 33, "sqli-concatenation", "injection SQL possible")],
    1: [("tests/test_panier.py", 18, "test_total_remise", "un test fonctionnel échoue")],
}


def _etapes(selection, bloquante):
    resultat = []
    for num, nom, _ in ETAPES:
        etape = {"num": num, "nom": nom, "code": 0, "duree_s": 0.0, "constats": []}
        if num not in selection:
            etape["statut"] = "non_execute"
        elif bloquante is None or num < bloquante:
            etape["statut"] = "ok"
            etape["duree_s"] = round(0.1 + num * 0.4, 2)
        elif num == bloquante:
            fichier, ligne, regle, description = random.choice(DEFAUTS[num])
            etape.update(statut="echec", code=ETAPES[num - 1][2], duree_s=0.3, detail="%s:%d  règle : %s" % (fichier, ligne, regle),
                         constats=[{"fichier": fichier, "ligne": ligne, "regle": regle, "description": description,
                                    "correctif": "Corriger le défaut signalé puis relancer la chaîne.", "gravite": ""}])
        else:
            etape["statut"] = "non_execute"
        resultat.append(etape)
    return resultat


def generer(chemin, jours=14, graine=42):
    """Crée une base de démonstration avec une activité réaliste sur plusieurs jours."""
    random.seed(graine)
    chemin = Path(chemin)
    if chemin.exists():
        chemin.unlink()
    maintenant = datetime.now().replace(microsecond=0)
    evenements = []
    for jour in range(jours - 1, -1, -1):
        base = (maintenant - timedelta(days=jour)).replace(hour=9, minute=0, second=0)
        if base.weekday() >= 5:
            continue
        for _ in range(random.randint(3, 8)):
            candidats = [d for d in DEVELOPPEURS if not (d == "Nadia E." and jour < 5)]  # Nadia : machine silencieuse
            auteur, projet = random.choice(candidats), random.choice(list(PROJETS))
            branche, message = random.choice(PROJETS[projet]), random.choice(MESSAGES)
            moment = base + timedelta(minutes=random.randint(0, 540), seconds=random.randint(0, 59))
            if moment > maintenant:
                moment = maintenant - timedelta(minutes=random.randint(1, 30))
            commit = "%07x" % random.randrange(16 ** 7)
            tirage = random.random()
            if tirage < 0.07:   # commit fait avec --no-verify
                evenements.append(_evenement(moment, "pre-commit", projet, branche, auteur, commit, message,
                                             "NON_CONTROLE", None, [], detail="Commit créé sans contrôle : le hook pre-commit n'a pas tourné (git commit --no-verify)."))
                continue
            bloquante = random.choice([1, 3, 4, 4, 5]) if tirage < 0.30 else None
            evenements.append(_evenement(moment, "pre-commit", projet, branche, auteur, commit, message,
                                         "BLOQUEE" if bloquante and bloquante >= 3 else "PARTIEL",
                                         ETAPES[bloquante - 1][2] if bloquante and bloquante >= 3 else 0,
                                         _etapes({3, 4, 5}, bloquante if bloquante and bloquante >= 3 else None)))
            if bloquante and bloquante >= 3:
                continue
            if random.random() < 0.6:
                blocage = bloquante if bloquante == 1 else (random.choice([1, 4, 5]) if random.random() < 0.15 else None)
                evenements.append(_evenement(moment + timedelta(minutes=2), "pre-push", projet, branche, auteur, commit, message,
                                             "BLOQUEE" if blocage else "AUTORISEE", ETAPES[blocage - 1][2] if blocage else 0,
                                             _etapes({1, 2, 3, 4, 5}, blocage)))
            if random.random() < 0.2:
                blocage = random.choice([None, None, None, 4])
                evenements.append(_evenement(moment + timedelta(minutes=5), "docker", projet, branche, auteur, commit, message,
                                             "BLOQUEE" if blocage else "AUTORISEE", ETAPES[blocage - 1][2] if blocage else 0,
                                             _etapes({1, 2, 3, 4, 5}, blocage)))
    evenements.sort(key=lambda e: e["date"])
    for ev in evenements:
        journal.enregistrer(chemin, ev)
    return len(evenements)


def _evenement(moment, source, projet, branche, auteur, commit, message, verdict, code, etapes, detail=None):
    bloquantes = [e for e in etapes if e["statut"] == "echec"]
    return {"date": moment.isoformat(timespec="seconds"), "source": source, "projet": projet, "branche": branche,
            "auteur": auteur, "commit_hash": commit, "message": message, "fichiers": [],
            "verdict": verdict, "code": code, "emetteur": auteur, "machine": "PC-" + auteur.split()[0].upper(),
            "etape_bloquante": "%d/5 %s" % (bloquantes[0]["num"], bloquantes[0]["nom"]) if bloquantes else None,
            "duree_s": round(sum(e["duree_s"] for e in etapes), 2), "options": {"demo": True},
            "etapes": etapes, "trace": "(données fictives)", "detail": detail}
