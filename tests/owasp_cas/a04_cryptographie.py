"""Cas de test des règles A04."""
import hashlib
import random
import secrets
import ssl

import requests
from Crypto.Cipher import AES, DES


def hachage(password, nom):
    # ruleid: securegate-owasp-a04-hachage-mot-de-passe
    a = hashlib.md5(password.encode())
    # ruleid: securegate-owasp-a04-hachage-mot-de-passe
    b = hashlib.sha256(password.encode("utf-8"))
    # ok: securegate-owasp-a04-hachage-mot-de-passe
    c = hashlib.sha256(nom.encode())
    # ok: securegate-owasp-a04-hachage-mot-de-passe
    d = hashlib.pbkdf2_hmac("sha256", password.encode(), b"sel", 600000)
    return a, b, c, d


def aleatoire():
    # ruleid: securegate-owasp-a04-aleatoire-non-sur
    token = random.randint(0, 999999)
    # ruleid: securegate-owasp-a04-aleatoire-non-sur
    session_id = "".join(random.choice("abcdef") for _ in range(16))
    # ok: securegate-owasp-a04-aleatoire-non-sur
    de = random.randint(1, 6)
    # ok: securegate-owasp-a04-aleatoire-non-sur
    jeton = secrets.token_urlsafe(32)
    return token, session_id, de, jeton


def chiffrement(cle):
    # ruleid: securegate-owasp-a04-chiffrement-obsolete
    a = AES.new(cle, AES.MODE_ECB)
    # ruleid: securegate-owasp-a04-chiffrement-obsolete
    b = DES.new(cle, DES.MODE_CBC)
    # ok: securegate-owasp-a04-chiffrement-obsolete
    c = AES.new(cle, AES.MODE_GCM)
    return a, b, c


def reseau(url):
    # ruleid: securegate-owasp-a04-tls-desactive
    requests.get(url, verify=False)
    # ruleid: securegate-owasp-a04-tls-desactive
    ctx = ssl._create_unverified_context()
    # ok: securegate-owasp-a04-tls-desactive
    requests.get(url, verify=True)
    # ok: securegate-owasp-a04-tls-desactive
    requests.get(url, timeout=5)
    return ctx


def transmission():
    # ruleid: securegate-owasp-a04-transmission-en-clair
    requests.get("http://exemple.org/api", timeout=5)
    # ok: securegate-owasp-a04-transmission-en-clair
    requests.get("https://exemple.org/api", timeout=5)
    # ok: securegate-owasp-a04-transmission-en-clair
    requests.get("http://localhost:8080/health", timeout=5)
