#!/bin/bash

set -e

# Fonction pour afficher un message
log() { echo "$(date '+%Y-%m-%d %H:%M:%S') - $1"; }

log "🚀 Démarrage du Comparateur CV Kodetis..."

if [ ! -d ".venv" ]; then
  log "📦 Creation de l'environnement virtuel .venv"
  python3 -m venv .venv
  # Installer les dépendances pip à partir du fichier requirements.txt
  log "📦 Installation des dépendances python"
  .venv/bin/pip install -r requirements.txt
fi

# Activer l'environnement virtuel
# On évite d'utiliser source à cause de set -e
# Nous exécutons le serveur en utilisant python3 -m venv pour assurer le bon PATH
export FLASK_APP=src/backend/app.py
export FLASK_ENV=development

log "✅ Serveur backend démarré sur http://localhost:5001"
log "📋 Ouvrez src/frontend/index.html dans votre navigateur pour accéder à l'interface"
log "Appuyez sur Ctrl+C pour arrêter le serveur"

# Démarrer le serveur Flask 
# Utilisons python3 directement pour éviter l'appel python inexistant
.venv/bin/python src/backend/app.py

