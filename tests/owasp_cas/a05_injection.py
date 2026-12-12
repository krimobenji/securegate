"""Cas de test des règles A05 (jamais exécuté : lu par Semgrep). « ruleid » = doit être signalé, « ok » = ne doit pas l'être."""
import os
import subprocess

from flask import Markup, render_template_string, request


def commandes(nom):
    # ruleid: securegate-owasp-a05-commande-shell
    os.system("ping " + nom)
    # ruleid: securegate-owasp-a05-commande-shell
    subprocess.run(nom, shell=True)
    # ok: securegate-owasp-a05-commande-shell
    os.system("ls")
    # ok: securegate-owasp-a05-commande-shell
    subprocess.run(["ping", nom])
    # ok: securegate-owasp-a05-commande-shell
    subprocess.run("ls -l", shell=True)


def evaluation(texte):
    # ruleid: securegate-owasp-a05-eval-exec
    eval(texte)
    # ruleid: securegate-owasp-a05-eval-exec
    exec(texte)
    # ok: securegate-owasp-a05-eval-exec
    eval("1 + 1")


def html(nom):
    # ruleid: securegate-owasp-a05-html-non-echappe
    page = Markup("<b>" + nom + "</b>")
    # ruleid: securegate-owasp-a05-html-non-echappe
    page = render_template_string("<p>" + nom + "</p>")
    # ok: securegate-owasp-a05-html-non-echappe
    page = Markup("<b>fixe</b>")
    # ok: securegate-owasp-a05-html-non-echappe
    page = render_template_string("<p>{{ nom }}</p>", nom=nom)
    return page


def requete(connexion):
    nom = request.args.get("nom")
    # ruleid: securegate-owasp-a05-requete-vers-execution
    connexion.execute("SELECT * FROM t WHERE n = '%s'" % nom)
    # ok: securegate-owasp-a05-requete-vers-execution
    connexion.execute("SELECT * FROM t WHERE n = ?", (nom,))
    # ok: securegate-owasp-a05-requete-vers-execution
    connexion.execute("SELECT * FROM t WHERE n = ?", (int(request.args.get("n")),))
    # ok: securegate-owasp-a05-requete-vers-execution
    connexion.execute("SELECT 1")
