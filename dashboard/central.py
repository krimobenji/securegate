"""Serveur central : jetons d'accès par machine, réception et validation des événements, état des machines."""
import hashlib
import json
import re
import secrets
from contextlib import contextmanager
from datetime import datetime, timedelta

from pipeline import journal
from security import owasp as catalogue

PREFIXE_JETON = "sg_"
LOT_MAX = 200
SILENCE_JOURS = 4
STATUTS_ETAPES = ("ok", "echec", "env", "non_execute")
MOTIF_UID = re.compile(r"^[0-9a-f]{32}$")

SCHEMA_JETONS = """
CREATE TABLE IF NOT EXISTS jetons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nom TEXT NOT NULL,
    empreinte TEXT NOT NULL UNIQUE,
    cree_le TEXT NOT NULL,
    revoque_le TEXT,
    dernier_vu TEXT
)
"""
REQUETE_MACHINES = """
SELECT COALESCE(emetteur, 'Local') AS nom, COUNT(*) AS total,
       SUM(CASE WHEN verdict IN ('BLOQUEE', 'ENVIRONNEMENT') THEN 1 ELSE 0 END) AS refuses,
       SUM(CASE WHEN verdict = 'NON_CONTROLE' THEN 1 ELSE 0 END) AS sans_controle,
       MAX(date) AS dernier, COUNT(DISTINCT projet) AS projets, GROUP_CONCAT(DISTINCT machine) AS machines
FROM evenements GROUP BY COALESCE(emetteur, 'Local')
"""
# Mise à jour d'abord, insertion ensuite : un « upsert » consommerait un numéro à chaque renvoi et laisserait des trous.
REQUETE_COMPLETER = """
UPDATE evenements SET commit_hash = :commit_hash, message = :message, recu_le = :recu_le
WHERE uid = :uid AND emetteur = :emetteur
"""
REQUETE_INSERER = """
INSERT INTO evenements (date, source, projet, branche, auteur, commit_hash, message, fichiers, verdict, code,
    etape_bloquante, duree_s, options, etapes, trace, detail, uid, machine, emetteur, recu_le, envoye)
VALUES (:date, :source, :projet, :branche, :auteur, :commit_hash, :message, :fichiers, :verdict, :code,
    :etape_bloquante, :duree_s, :options, :etapes, :trace, :detail, :uid, :machine, :emetteur, :recu_le, 1)
ON CONFLICT(uid) DO NOTHING
"""


@contextmanager
def connexion(chemin):
    with journal.connexion(chemin) as base:
        base.execute(SCHEMA_JETONS)
        yield base


def maintenant():
    return datetime.now().isoformat(timespec="seconds")


# --- jetons -----------------------------------------------------------------

def empreinte(jeton):
    return hashlib.sha256(jeton.encode("utf-8")).hexdigest()


def creer_jeton(chemin, nom):
    """Crée un jeton. Il n'est montré qu'une fois : seule son empreinte est conservée."""
    nom = (nom or "").strip()
    if not nom or len(nom) > 100:
        raise ValueError("Le nom doit faire entre 1 et 100 caractères.")
    jeton = PREFIXE_JETON + secrets.token_urlsafe(32)
    with connexion(chemin) as base:
        base.execute("INSERT INTO jetons (nom, empreinte, cree_le) VALUES (?, ?, ?)", (nom, empreinte(jeton), maintenant()))
    return jeton


def lister_jetons(chemin):
    with connexion(chemin) as base:
        return [dict(ligne) for ligne in base.execute(
            "SELECT id, nom, cree_le, revoque_le, dernier_vu FROM jetons ORDER BY id")]


def revoquer_jeton(chemin, numero):
    with connexion(chemin) as base:
        return base.execute("UPDATE jetons SET revoque_le = ? WHERE id = ? AND revoque_le IS NULL",
                            (maintenant(), numero)).rowcount > 0


def authentifier(chemin, en_tete):
    """Retourne le jeton (id, nom) si l'en-tête « Authorization: Bearer ... » est valide et non révoqué."""
    if not en_tete or not en_tete.startswith("Bearer "):
        return None
    jeton = en_tete[len("Bearer "):].strip()
    if not jeton.startswith(PREFIXE_JETON) or len(jeton) > 200:
        return None
    with connexion(chemin) as base:
        ligne = base.execute("SELECT id, nom FROM jetons WHERE empreinte = ? AND revoque_le IS NULL",
                             (empreinte(jeton),)).fetchone()
        if ligne is None:
            return None
        base.execute("UPDATE jetons SET dernier_vu = ? WHERE id = ?", (maintenant(), ligne["id"]))
        return dict(ligne)


# --- validation : on ne fait jamais confiance au contenu reçu -------------------

def texte(valeur, maximum, obligatoire=False):
    if valeur is None:
        if obligatoire:
            raise ValueError("champ texte obligatoire manquant")
        return None
    if not isinstance(valeur, str):
        raise ValueError("un champ texte attendu")
    propre = valeur.replace("\x00", "")[:maximum]
    if obligatoire and not propre.strip():
        raise ValueError("champ texte obligatoire vide")
    return propre


def entier(valeur, defaut=0):
    if valeur is None:
        return defaut
    if isinstance(valeur, bool) or not isinstance(valeur, int):
        raise ValueError("un entier attendu")
    return valeur


def nombre(valeur):
    if valeur is None:
        return 0.0
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float)):
        raise ValueError("un nombre attendu")
    return round(float(valeur), 2)


def nettoyer_constat(c):
    if not isinstance(c, dict):
        raise ValueError("constat invalide")
    return {"fichier": texte(c.get("fichier") or "", 300), "ligne": entier(c.get("ligne")),
            "regle": texte(c.get("regle") or "", 200), "description": texte(c.get("description") or "", 500),
            "correctif": texte(c.get("correctif") or "", 500), "gravite": texte(c.get("gravite") or "", 50),
            "owasp": c["owasp"] if catalogue.code_valide(c.get("owasp")) else ""}


def nettoyer_etape(e):
    if not isinstance(e, dict) or e.get("statut") not in STATUTS_ETAPES:
        raise ValueError("étape invalide")
    constats = e.get("constats") or []
    if not isinstance(constats, list) or len(constats) > 100:
        raise ValueError("trop de constats")
    etape = {"num": entier(e.get("num")), "nom": texte(e.get("nom") or "", 100), "statut": e["statut"],
             "code": entier(e.get("code")), "duree_s": nombre(e.get("duree_s")),
             "constats": [nettoyer_constat(c) for c in constats]}
    if e.get("detail"):
        etape["detail"] = texte(e["detail"], 2000)
    if e.get("non_applicable") is True:
        etape["non_applicable"] = True
    avertissements = e.get("avertissements") or []
    if not isinstance(avertissements, list) or len(avertissements) > 100:
        raise ValueError("trop d'avertissements")
    if avertissements:
        etape["avertissements"] = [nettoyer_constat(c) for c in avertissements]
    return etape


def nettoyer_options(options):
    if not isinstance(options, dict):
        raise ValueError("options invalides")
    propres = {}
    for cle, valeur in list(options.items())[:20]:
        if isinstance(valeur, (bool, int, float)) or valeur is None:
            propres[str(cle)[:50]] = valeur
        elif isinstance(valeur, list):
            propres[str(cle)[:50]] = [v for v in valeur[:20] if isinstance(v, (int, str))]
        else:
            propres[str(cle)[:50]] = str(valeur)[:200]
    return propres


def nettoyer_date(valeur):
    try:
        date = datetime.fromisoformat(valeur).replace(tzinfo=None)
    except (TypeError, ValueError):
        raise ValueError("date invalide")
    if date > datetime.now() + timedelta(days=1) or date.year < 2020:
        raise ValueError("date hors limites")
    return date.isoformat(timespec="seconds")


def valider_evenement(brut):
    """Reconstruit un événement propre à partir de données reçues, ou lève ValueError."""
    if not isinstance(brut, dict):
        raise ValueError("événement invalide")
    if not isinstance(brut.get("uid"), str) or not MOTIF_UID.match(brut["uid"]):
        raise ValueError("uid invalide (32 caractères hexadécimaux attendus)")
    if brut.get("source") not in journal.SOURCES:
        raise ValueError("source inconnue")
    if brut.get("verdict") not in journal.VERDICTS:
        raise ValueError("verdict inconnu")
    fichiers, etapes = brut.get("fichiers") or [], brut.get("etapes") or []
    if not isinstance(fichiers, list) or len(fichiers) > journal.FICHIERS_MAX or not isinstance(etapes, list) or len(etapes) > 10:
        raise ValueError("listes trop longues ou invalides")
    return {
        "uid": brut["uid"], "date": nettoyer_date(brut.get("date")), "source": brut["source"],
        "projet": texte(brut.get("projet"), 200, obligatoire=True), "branche": texte(brut.get("branche"), 200),
        "auteur": texte(brut.get("auteur"), 200), "commit_hash": texte(brut.get("commit_hash"), 64),
        "message": texte(brut.get("message"), 1000), "verdict": brut["verdict"],
        "code": None if brut.get("code") is None else entier(brut["code"]),
        "etape_bloquante": texte(brut.get("etape_bloquante"), 200), "duree_s": nombre(brut.get("duree_s")),
        "trace": texte(brut.get("trace"), 500), "detail": texte(brut.get("detail"), 2000),
        "machine": texte(brut.get("machine"), 200),
        "fichiers": [texte(f, 300, obligatoire=True) for f in fichiers],
        "options": nettoyer_options(brut.get("options") or {}),
        "etapes": [nettoyer_etape(e) for e in etapes],
    }


def traiter_lot(chemin, emetteur, evenements):
    """Valide et enregistre un lot. L'émetteur est celui du jeton : il ne peut pas être usurpé."""
    acceptes, rejetes = [], []
    recu = maintenant()
    for brut in evenements:
        uid = brut.get("uid") if isinstance(brut, dict) and isinstance(brut.get("uid"), str) else None
        try:
            ev = valider_evenement(brut)
        except ValueError as erreur:
            rejetes.append({"uid": uid, "raison": str(erreur)})
            continue
        ligne = dict(ev, emetteur=emetteur, recu_le=recu, fichiers=json.dumps(ev["fichiers"], ensure_ascii=False),
                     options=json.dumps(ev["options"], ensure_ascii=False),
                     etapes=json.dumps(ev["etapes"], ensure_ascii=False))
        with connexion(chemin) as base:
            ecrit = (base.execute(REQUETE_COMPLETER, ligne).rowcount > 0
                     or base.execute(REQUETE_INSERER, ligne).rowcount > 0)
        if ecrit:
            acceptes.append(ev["uid"])
        else:
            rejetes.append({"uid": ev["uid"], "raison": "cet identifiant appartient à un autre émetteur"})
    return {"acceptes": acceptes, "rejetes": rejetes}


# --- état des machines -----------------------------------------------------------

def machines(chemin, aujourdhui=None, silence_jours=SILENCE_JOURS):
    """Une ligne par émetteur (jeton) : activité, dernière réception, statut. Inclut les jetons sans activité."""
    aujourdhui = aujourdhui or datetime.now()
    with connexion(chemin) as base:
        activite = {l["nom"]: dict(l) for l in base.execute(REQUETE_MACHINES)}
        jetons = [dict(l) for l in base.execute("SELECT nom, cree_le, revoque_le, dernier_vu FROM jetons ORDER BY id")]
    lignes = {}
    for jeton in jetons:
        a = activite.pop(jeton["nom"], None)
        lignes[jeton["nom"]] = construire_ligne(jeton["nom"], a, jeton, aujourdhui, silence_jours)
    for nom, a in activite.items():
        lignes[nom] = construire_ligne(nom, a, None, aujourdhui, silence_jours)
    return sorted(lignes.values(), key=lambda l: (l["ordre"], l["nom"]))


def construire_ligne(nom, activite, jeton, aujourdhui, silence_jours):
    ligne = {"nom": nom, "total": 0, "refuses": 0, "sans_controle": 0, "projets": 0, "machines": "",
             "dernier": None, "dernier_affiche": "—", "revoque": bool(jeton and jeton["revoque_le"])}
    if activite:
        ligne.update(total=activite["total"], refuses=activite["refuses"] or 0, sans_controle=activite["sans_controle"] or 0,
                     projets=activite["projets"], machines=(activite["machines"] or "").replace(",", ", "),
                     dernier=activite["dernier"])
    if ligne["dernier"]:
        date = datetime.fromisoformat(ligne["dernier"])
        ligne["dernier_affiche"] = date.strftime("%d/%m/%Y %H:%M")
        jours = (aujourdhui - date).days
    else:
        jours = None
    if ligne["revoque"]:
        ligne.update(statut="Jeton révoqué", classe="warn", ordre=3)
    elif jours is None:
        ligne.update(statut="Jamais connectée", classe="warn", ordre=1)
    elif jours >= silence_jours:
        ligne.update(statut="Silencieuse depuis %d jours" % jours, classe="ko", ordre=0)
    else:
        ligne.update(statut="Active", classe="ok", ordre=2)
    return ligne
