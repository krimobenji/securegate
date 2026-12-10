#!/bin/sh
# Rend la commande « securegate » disponible dans tous les dossiers (lien dans ~/.local/bin).
cd "$(dirname "$0")/.." || exit 1
chmod +x bin/securegate
mkdir -p "$HOME/.local/bin"
ln -sf "$(pwd)/bin/securegate" "$HOME/.local/bin/securegate"
echo "Commande « securegate » installée : $HOME/.local/bin/securegate"
case ":$PATH:" in
    *":$HOME/.local/bin:"*) echo "Elle est utilisable tout de suite : essayez « securegate --help »." ;;
    *) echo "Ouvrez un NOUVEAU terminal (ou tapez : source ~/.profile), puis essayez « securegate --help »."
       echo "Si la commande reste introuvable, ajoutez cette ligne à ~/.bashrc : export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac
