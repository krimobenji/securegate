/* Mise à jour en direct : relit la page et remplace seulement les zones « data-direct » qui ont changé.
   Les filtres en cours de saisie et la position dans la page ne bougent pas. Le contenu vient du même serveur, déjà échappé. */
(function () {
  "use strict";
  var delai = Number(document.body.dataset.delai || 2) * 1000;
  var adresse = location.origin + location.pathname + location.search;
  var enCours = false;

  function plusGrandNumero() {
    var numeros = Array.from(document.querySelectorAll("tr[data-numero]"), function (l) { return Number(l.dataset.numero); });
    return numeros.length ? Math.max.apply(null, numeros) : 0;
  }

  function etat(texte, coupe) {
    document.body.classList.toggle("coupe", coupe);
    if (coupe) { document.title = texte; }
  }

  function remplacer(nouvelle) {
    var avant = plusGrandNumero();
    var zones = new Set(Array.from(nouvelle.querySelectorAll("[data-direct]"), function (z) { return z.dataset.direct; }));
    var ici = new Set(Array.from(document.querySelectorAll("[data-direct]"), function (z) { return z.dataset.direct; }));
    if (zones.size !== ici.size) { location.reload(); return; }  // premier événement : la structure de la page change
    zones.forEach(function (nom) {
      var ancienne = document.querySelector('[data-direct="' + nom + '"]');
      var recente = nouvelle.querySelector('[data-direct="' + nom + '"]');
      if (ancienne && !ancienne.isEqualNode(recente)) { ancienne.replaceWith(document.adoptNode(recente)); }
    });
    document.querySelectorAll("tr[data-numero]").forEach(function (ligne) {
      if (Number(ligne.dataset.numero) > avant) { ligne.classList.add("nouveau"); }
    });
  }

  function relire() {
    if (enCours || document.hidden) { return; }
    enCours = true;
    fetch(adresse, { credentials: "same-origin", cache: "no-store" })
      .then(function (reponse) { if (!reponse.ok) { throw new Error(reponse.status); } return reponse.text(); })
      .then(function (texte) {
        var nouvelle = new DOMParser().parseFromString(texte, "text/html");
        document.title = nouvelle.title;
        etat("", false);
        remplacer(nouvelle);
      })
      .catch(function () { etat("Connexion perdue · SecureGate", true); })
      .finally(function () { enCours = false; });
  }

  setInterval(relire, delai);
  document.addEventListener("visibilitychange", relire);
}());
