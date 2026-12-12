"""Cas de test des règles A02."""
from flask import Flask, make_response
from flask_cors import CORS

app = Flask(__name__)

# ruleid: securegate-owasp-a02-cle-secrete-en-dur
app.secret_key = "change-me-please"
# ruleid: securegate-owasp-a02-cle-secrete-en-dur
app.config["SECRET_KEY"] = "abcdef123456"
# ok: securegate-owasp-a02-cle-secrete-en-dur
app.config["SECRET_KEY"] = __import__("os").environ["SECRET_KEY"]
# ruleid: securegate-owasp-a02-cookie-non-protege
app.config["SESSION_COOKIE_SECURE"] = False
# ok: securegate-owasp-a02-cookie-non-protege
app.config["SESSION_COOKIE_SECURE"] = True
# ruleid: securegate-owasp-a02-cors-ouvert
CORS(app)
# ok: securegate-owasp-a02-cors-ouvert
CORS(app, origins=["https://exemple.org"])
# ruleid: securegate-owasp-a02-hotes-autorises-ouverts
ALLOWED_HOSTS = ["*"]
# ok: securegate-owasp-a02-hotes-autorises-ouverts
ALLOWED_HOSTS = ["exemple.org"]
# ruleid: securegate-owasp-a02-debug-actif
app.debug = True


def demarrer(reponse):
    # ruleid: securegate-owasp-a02-debug-actif
    app.run(debug=True)
    # ok: securegate-owasp-a02-debug-actif
    app.run(debug=False)
    # ok: securegate-owasp-a02-debug-actif
    app.run(port=8080)
    # ruleid: securegate-owasp-a02-cookie-non-protege
    reponse.set_cookie("sid", "x", httponly=False)
    # ok: securegate-owasp-a02-cookie-non-protege
    reponse.set_cookie("sid", "x", httponly=True, secure=True)
    # ruleid: securegate-owasp-a02-cors-ouvert
    reponse.headers["Access-Control-Allow-Origin"] = "*"
    return make_response(reponse)
