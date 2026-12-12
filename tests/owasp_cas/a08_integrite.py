"""Cas de test des règles A08."""
import json
import pickle

import requests
import yaml


def deserialiser(octets, texte):
    # ruleid: securegate-owasp-a08-deserialisation-dangereuse
    a = pickle.loads(octets)
    # ok: securegate-owasp-a08-deserialisation-dangereuse
    f = json.loads(texte)
    # ruleid: securegate-owasp-a08-yaml-non-sur
    b = yaml.load(texte)
    # ruleid: securegate-owasp-a08-yaml-non-sur
    c = yaml.load(texte, Loader=yaml.Loader)
    # ok: securegate-owasp-a08-yaml-non-sur
    d = yaml.safe_load(texte)
    # ok: securegate-owasp-a08-yaml-non-sur
    e = yaml.load(texte, Loader=yaml.SafeLoader)
    return a, b, c, d, e, f


def telecharger(url):
    code = requests.get(url, timeout=5).text
    # ruleid: securegate-owasp-a08-code-telecharge-execute
    compile(code, "telecharge", "exec")
    # ok: securegate-owasp-a08-code-telecharge-execute
    print(len(code))
