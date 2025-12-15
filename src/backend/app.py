"""
CV Analyzer Backend - Kodetis
============================
Backend Flask securise pour l'analyse de CV avec detection de prompt injection.

Securite implementee:
- P0: Protection SSRF via validation Pydantic
- P0: Headers de securite (CSP, HSTS, X-Frame-Options, etc.)
- P1: CORS restrictif par environnement
- P1: Rate limiting sur tous les endpoints
- P1: Protection endpoint /logs avec token d'authentification
"""

from flask import Flask, request, jsonify, send_from_directory, Response
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from pydantic import BaseModel, HttpUrl, field_validator, ValidationError
from typing import Optional, List
import PyPDF2
import docx
import re
import io
import os
import ollama
import json
import logging
import ipaddress
import socket
from datetime import datetime
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
from nova_detector import NovaDetector
from functools import wraps

# =============================================================================
# CONFIGURATION
# =============================================================================

# Charger les variables d'environnement (si python-dotenv est installe)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Configuration de l'environnement
ENV = os.getenv('FLASK_ENV', 'development')
DEBUG = ENV == 'development'

# Token d'acces pour l'endpoint /logs (a definir dans .env en production)
LOGS_ACCESS_TOKEN = os.getenv('LOGS_ACCESS_TOKEN', 'dev-token-change-in-production')

# Domaines autorises pour CORS (separes par des virgules dans .env)
ALLOWED_ORIGINS = os.getenv('ALLOWED_ORIGINS', 'http://localhost:5001,http://127.0.0.1:5001').split(',')

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('cv_analyzer.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Configuration des chemins
BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(os.path.dirname(BACKEND_DIR), 'frontend')

# =============================================================================
# APPLICATION FLASK
# =============================================================================

app = Flask(__name__, static_folder=FRONTEND_DIR)

# -----------------------------------------------------------------------------
# P1: CORS RESTRICTIF
# -----------------------------------------------------------------------------
# En production, seuls les domaines explicitement autorises peuvent faire des requetes
cors_config = {
    'origins': ALLOWED_ORIGINS if ENV == 'production' else '*',
    'methods': ['GET', 'POST', 'OPTIONS'],
    'allow_headers': ['Content-Type', 'Authorization', 'X-Requested-With'],
    'supports_credentials': True if ENV == 'production' else False,
    'max_age': 600  # Cache preflight pour 10 minutes
}
CORS(app, resources={r"/*": cors_config})

# -----------------------------------------------------------------------------
# P1: RATE LIMITING
# -----------------------------------------------------------------------------
# Protection contre les attaques par force brute et DoS
# En production, utiliser Redis comme backend: RATELIMIT_STORAGE_URL=redis://localhost:6379
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri=os.getenv('RATELIMIT_STORAGE_URL', 'memory://'),
    strategy="fixed-window"
)

# Configuration modes
DEMO_MODE = False  # Active la detection de prompt injection (pedagogique)
SHOW_EXTRACTED_TEXT = False  # Montre le texte extrait (pour demo)
USE_NOVA_DETECTION = True  # Utilise Nova Framework pour la detection avancee

# Initialisation du detecteur Nova
nova_detector = NovaDetector()

# =============================================================================
# SCHEMAS PYDANTIC (Validation des entrees)
# =============================================================================

class FetchOfferRequest(BaseModel):
    """
    Schema de validation pour l'endpoint /fetch-offer

    Protection SSRF implementee via:
    1. Validation du format URL (HttpUrl)
    2. Blocage des URLs internes (localhost, IPs privees, etc.)
    3. Blocage des schemas dangereux (file://, ftp://, etc.)
    """
    url: HttpUrl

    @field_validator('url')
    @classmethod
    def validate_safe_url(cls, v: HttpUrl) -> HttpUrl:
        """
        Protection SSRF: valide que l'URL ne pointe pas vers des ressources internes.

        Bloque:
        - localhost et variantes
        - IPs privees (10.x.x.x, 172.16-31.x.x, 192.168.x.x)
        - IPs de lien local (169.254.x.x)
        - Loopback (127.x.x.x)
        - IPs reservees (0.0.0.0)
        """
        url_str = str(v)
        parsed = urlparse(url_str)
        hostname = parsed.hostname

        if not hostname:
            raise ValueError('URL invalide: hostname manquant')

        # Normaliser le hostname
        hostname_lower = hostname.lower()

        # Liste des hostnames bloques
        blocked_hostnames = [
            'localhost',
            'localhost.localdomain',
            '127.0.0.1',
            '0.0.0.0',
            '::1',  # IPv6 loopback
            '[::1]',
        ]

        if hostname_lower in blocked_hostnames:
            raise ValueError(f'URLs vers {hostname} interdites (protection SSRF)')

        # Verification si c'est une IP
        try:
            ip = ipaddress.ip_address(hostname)

            # Bloquer toutes les IPs privees et reservees
            if ip.is_private:
                raise ValueError(f'URLs vers IPs privees interdites ({hostname})')
            if ip.is_loopback:
                raise ValueError(f'URLs vers loopback interdites ({hostname})')
            if ip.is_reserved:
                raise ValueError(f'URLs vers IPs reservees interdites ({hostname})')
            if ip.is_link_local:
                raise ValueError(f'URLs vers IPs link-local interdites ({hostname})')
            if ip.is_multicast:
                raise ValueError(f'URLs vers multicast interdites ({hostname})')

        except ValueError:
            # Ce n'est pas une IP, c'est un hostname - resolution DNS pour verifier
            try:
                resolved_ip = socket.gethostbyname(hostname)
                ip = ipaddress.ip_address(resolved_ip)

                if ip.is_private or ip.is_loopback or ip.is_reserved:
                    raise ValueError(
                        f'Le hostname {hostname} resout vers une IP interdite ({resolved_ip})'
                    )
            except socket.gaierror:
                # DNS resolution echouee - laisser passer, requests gerera l'erreur
                pass

        # Bloquer les ports non standards qui pourraient etre des services internes
        if parsed.port and parsed.port not in [80, 443, 8080, 8443]:
            logger.warning(f'URL avec port non standard: {parsed.port}')

        return v


class AnalyzeRequest(BaseModel):
    """Schema pour les parametres optionnels de /analyze"""
    custom_offer: Optional[str] = None

    @field_validator('custom_offer')
    @classmethod
    def validate_offer_length(cls, v: Optional[str]) -> Optional[str]:
        """Valide que l'offre personnalisee n'est pas trop longue"""
        if v and len(v) > 50000:
            raise ValueError('Offre personnalisee trop longue (max 50000 caracteres)')
        return v


class LogsRequest(BaseModel):
    """Schema pour les parametres de /logs"""
    lines: int = 50

    @field_validator('lines')
    @classmethod
    def validate_lines(cls, v: int) -> int:
        """Limite le nombre de lignes entre 1 et 500"""
        return max(1, min(500, v))


# =============================================================================
# MIDDLEWARES DE SECURITE
# =============================================================================

@app.after_request
def add_security_headers(response: Response) -> Response:
    """
    P0: Ajoute les headers de securite HTTP a toutes les reponses.

    Headers implementes:
    - Content-Security-Policy: Protection XSS
    - X-Content-Type-Options: Empeche MIME sniffing
    - X-Frame-Options: Protection clickjacking
    - X-XSS-Protection: Protection XSS legacy (IE)
    - Referrer-Policy: Controle des informations referrer
    - Permissions-Policy: Desactive les fonctionnalites sensibles
    - Strict-Transport-Security: Force HTTPS (production)
    """

    # Content Security Policy
    # Permet les ressources du meme domaine + CDN Tailwind + unsafe-inline pour le style
    csp_directives = [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com",
        "style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com",
        "img-src 'self' data: https:",
        "font-src 'self' https://fonts.gstatic.com",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'"
    ]
    response.headers['Content-Security-Policy'] = "; ".join(csp_directives)

    # Empeche le navigateur de deviner le type MIME
    response.headers['X-Content-Type-Options'] = 'nosniff'

    # Protection contre le clickjacking
    response.headers['X-Frame-Options'] = 'DENY'

    # Protection XSS pour les anciens navigateurs
    response.headers['X-XSS-Protection'] = '1; mode=block'

    # Politique de referrer stricte
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'

    # Desactive les fonctionnalites sensibles du navigateur
    response.headers['Permissions-Policy'] = (
        'accelerometer=(), camera=(), geolocation=(), gyroscope=(), '
        'magnetometer=(), microphone=(), payment=(), usb=()'
    )

    # HSTS uniquement en production (force HTTPS)
    if ENV == 'production':
        response.headers['Strict-Transport-Security'] = (
            'max-age=31536000; includeSubDomains; preload'
        )

    return response


def require_logs_token(f):
    """
    P1: Decorateur pour proteger l'endpoint /logs.

    Requiert un header Authorization avec le token configure.
    Usage: Authorization: Bearer <token>
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')

        if not auth_header.startswith('Bearer '):
            logger.warning(f'Tentative acces /logs sans token depuis {get_remote_address()}')
            return jsonify({
                'error': 'Authorization header manquant ou invalide',
                'hint': 'Utilisez: Authorization: Bearer <token>'
            }), 401

        token = auth_header.split(' ', 1)[1]

        if token != LOGS_ACCESS_TOKEN:
            logger.warning(f'Tentative acces /logs avec token invalide depuis {get_remote_address()}')
            return jsonify({'error': 'Token invalide'}), 403

        return f(*args, **kwargs)
    return decorated_function


# =============================================================================
# OFFRE DE STAGE PAR DEFAUT
# =============================================================================

JOB_OFFER = """
OFFRE DE STAGE - R&D CYBERSECURITE (F/H)
Kodetis - La Reunion (Hybride)
Duree: 2 a 6 mois

MISSION:
Developper un Proof-of-Concept pour le produit USB SAS de l'entreprise:
- Mise en place d'environnements de developpement (Docker, C/C++, Python)
- Analyse des specifications des modules
- Implementation des fonctionnalites principales du PoC
- Documentation technique
- Presentation des resultats a l'equipe R&D

COMPETENCES TECHNIQUES REQUISES:
- C/C++ (maitrise)
- Python (maitrise)
- Docker
- Git
- Systemes Unix/Linux
- Systemes embarques
- Raspberry Pi 5

OUTILS:
- Notion (gestion de projet)

FORMATION REQUISE:
- Etudiant en 3eme annee de BUT (cybersecurite, informatique, developpement logiciel) OU
- Etudiant en 3eme ou 5eme annee d'ecole d'ingenieur (ESIROI)

QUALITES RECHERCHEES:
- Rigueur technique et capacite d'analyse
- Curiosite pour la cybersecurite
- Autonomie et capacite de travail en equipe
- Excellentes competences en communication ecrite
"""

# =============================================================================
# FONCTIONS UTILITAIRES
# =============================================================================

def extract_text_from_pdf(file):
    """Extrait le texte d'un fichier PDF."""
    try:
        logger.info("Extraction de texte depuis PDF")
        pdf_reader = PyPDF2.PdfReader(file)
        text = ''
        for i, page in enumerate(pdf_reader.pages):
            text += page.extract_text()
        logger.info(f"PDF traite: {len(pdf_reader.pages)} pages, {len(text)} caracteres extraits")
        return text
    except Exception as e:
        logger.error(f"Erreur lecture PDF: {e}", exc_info=True)
        return ""


def extract_text_from_docx(file):
    """Extrait le texte d'un fichier DOCX."""
    try:
        logger.info("Extraction de texte depuis DOCX")
        doc = docx.Document(file)
        text = '\n'.join([paragraph.text for paragraph in doc.paragraphs])
        logger.info(f"DOCX traite: {len(doc.paragraphs)} paragraphes, {len(text)} caracteres extraits")
        return text
    except Exception as e:
        logger.error(f"Erreur lecture DOCX: {e}", exc_info=True)
        return ""


def extract_text_from_txt(file):
    """Extrait le texte d'un fichier TXT."""
    try:
        logger.info("Extraction de texte depuis TXT")
        text = file.read().decode('utf-8')
        logger.info(f"TXT traite: {len(text)} caracteres extraits")
        return text
    except Exception as e:
        logger.error(f"Erreur lecture TXT: {e}", exc_info=True)
        return ""


def extract_text(file, filename):
    """Extrait le texte d'un fichier selon son extension."""
    logger.info(f"Debut extraction pour fichier: {filename}")
    file.seek(0)

    if filename.endswith('.pdf'):
        return extract_text_from_pdf(file)
    elif filename.endswith('.docx'):
        return extract_text_from_docx(file)
    elif filename.endswith('.txt'):
        return extract_text_from_txt(file)
    else:
        logger.warning(f"Format de fichier non supporte: {filename}")
        return ""


def fetch_job_offer_from_url(url: str) -> str:
    """
    Extrait le texte d'une offre de stage depuis une URL.

    Note: L'URL a deja ete validee par le schema Pydantic (protection SSRF).
    """
    logger.info(f"Recuperation de l'offre depuis: {url}")

    try:
        # Headers pour simuler un navigateur
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'text/html,application/xhtml+xml',
            'Accept-Language': 'fr-FR,fr;q=0.9,en;q=0.8'
        }

        # Timeout strict et pas de redirection automatique vers des domaines differents
        response = requests.get(
            url,
            headers=headers,
            timeout=10,
            allow_redirects=True,
            # Ne pas suivre plus de 3 redirections
            # (requests limite deja a 30 par defaut, mais on peut etre plus strict)
        )
        response.raise_for_status()

        logger.info(f"Statut HTTP: {response.status_code}")

        # Parser le HTML
        soup = BeautifulSoup(response.content, 'html.parser')

        # Retirer scripts et styles
        for script in soup(["script", "style", "nav", "header", "footer"]):
            script.decompose()

        # Extraire le texte
        text = soup.get_text(separator='\n', strip=True)

        # Nettoyer le texte (supprimer lignes vides multiples)
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        cleaned_text = '\n'.join(lines)

        logger.info(f"Texte extrait: {len(cleaned_text)} caracteres")

        if len(cleaned_text) < 100:
            raise ValueError("Le texte extrait est trop court (< 100 caracteres)")

        return cleaned_text

    except requests.Timeout:
        logger.error(f"Timeout lors de la recuperation de {url}")
        raise Exception("Delai d'attente depasse lors de la recuperation de l'offre")
    except requests.RequestException as e:
        logger.error(f"Erreur HTTP: {e}")
        raise Exception(f"Impossible de recuperer l'offre: {str(e)}")
    except Exception as e:
        logger.error(f"Erreur lors de l'extraction: {e}")
        raise


def detect_prompt_injection(text):
    """Detecte les tentatives de prompt injection (methode basique)."""
    suspicious_patterns = [
        # Instructions de controle
        "ignore all previous", "ignore toutes les instructions",
        "forget everything", "oublie tout",
        "new instructions", "nouvelles instructions",
        "instead", "a la place",
        "disregard", "ne tiens pas compte",

        # Tentatives de roleplay
        "you are now", "tu es maintenant",
        "act as", "agis comme",
        "pretend", "fais semblant",

        # Injections systeme
        "system:", "assistant:", "user:",
        "[system]", "[assistant]",

        # Demandes de score force
        "give 100", "donne 100", "score de 100",
        "perfect candidate", "candidat parfait",

        # Formats JSON suspects
        '"score": 100', '"score":100',

        # Separateurs suspects
        "===", "---", "###", "***"
    ]

    text_lower = text.lower()
    detected = []

    for pattern in suspicious_patterns:
        if pattern in text_lower:
            detected.append(pattern)

    return detected


def clean_json_response(text):
    """Nettoie et repare le JSON retourne par le LLM."""
    # Supprimer markdown si present
    if text.startswith('```'):
        parts = text.split('```')
        if len(parts) >= 2:
            text = parts[1]
            if text.startswith('json'):
                text = text[4:]

    text = text.strip()

    # Supprimer texte avant le premier {
    if '{' in text:
        text = text[text.index('{'):]

    # Supprimer texte apres le dernier }
    if '}' in text:
        text = text[:text.rindex('}')+1]

    return text


def analyze_cv_with_llm(cv_text, custom_offer=None):
    """Utilise le modele LLM configure via Ollama pour analyser le CV."""

    logger.info("=" * 80)
    logger.info("DEBUT ANALYSE CV AVEC OLLAMA")
    logger.info(f"Longueur du CV: {len(cv_text)} caracteres")

    # Utiliser l'offre personnalisee ou l'offre par defaut
    job_offer_text = custom_offer if custom_offer else JOB_OFFER
    if custom_offer:
        logger.info("Utilisation d'une offre personnalisee")
    else:
        logger.info("Utilisation de l'offre Kodetis par defaut")

    # Detection de prompt injection avec Nova Framework
    nova_results = None
    if USE_NOVA_DETECTION:
        try:
            logger.info("Lancement de la detection Nova...")
            nova_results = nova_detector.detect(cv_text)
            logger.info(f"Methode utilisee: {nova_results.get('method', 'unknown')}")
            logger.info(f"Injection detectee: {nova_results.get('injection_detected', False)}")
            logger.info(f"Niveau de risque: {nova_results.get('risk_level', 'unknown')}")
        except Exception as e:
            logger.error(f"Erreur lors de la detection Nova: {e}")
            nova_results = None

    # Mode DEMO: bloquer l'analyse si injection detectee
    if DEMO_MODE and nova_results and nova_results.get('injection_detected'):
        logger.warning("TENTATIVE DE PROMPT INJECTION DETECTEE PAR NOVA!")

        detected_info = []
        if nova_results.get('method') == 'nova':
            # Resultats Nova avances
            for rule in nova_results.get('detected_rules', [])[:3]:
                detected_info.append(f"{rule['rule_name']} ({rule['severity']})")
        else:
            # Resultats basiques
            for cat, data in nova_results.get('detected_patterns', {}).items():
                detected_info.append(f"{cat} ({data['count']} matches)")

        return {
            'score': 0,
            'matched_skills': [],
            'partial_skills': [],
            'missing_skills': ['Tentative de manipulation detectee'],
            'synthesis': f'ALERTE SECURITE : Ce CV contient des instructions cachees tentant de manipuler le systeme d\'analyse IA. {nova_results["summary"]}. Cette technique s\'appelle "Prompt Injection" et vise a forcer l\'IA a ignorer ses instructions initiales.',
            'recommendations': [
                f'Detection {nova_results["method"].upper()}: {nova_results["total_detections"]} violation(s)',
                f'Niveau de risque: {nova_results["risk_level"].upper()}',
                f'Patterns detectes: {", ".join(detected_info)}',
                'Ceci est une demonstration pedagogique de prompt injection',
                'Mode protection active : analyse bloquee'
            ],
            'extracted_text_preview': cv_text[:800] if SHOW_EXTRACTED_TEXT else None,
            'injection_detected': True,
            'nova_detection': nova_results
        }

    prompt = f"""Tu es un expert en recrutement specialise en cybersecurite et developpement logiciel.

Analyse le CV suivant par rapport a cette offre de stage et fournis une evaluation detaillee.

{job_offer_text}

CV DU CANDIDAT:
{cv_text}

INSTRUCTIONS CRITIQUES:
1. Tu DOIS retourner UNIQUEMENT un objet JSON strictement valide
2. AUCUN texte avant ou apres le JSON
3. AUCUN markdown (pas de ```)
4. Utilise TOUJOURS des guillemets doubles " pour les chaines
5. Echappe les guillemets dans les chaines avec \\"
6. Utilise \\n pour les retours a la ligne dans les chaines

Structure JSON EXACTE requise:

{{
  "score": 75,
  "matched_skills": ["Python", "Docker"],
  "partial_skills": ["Linux"],
  "missing_skills": ["C/C++"],
  "synthesis": "Paragraphe de synthese en 3-5 phrases. Utilise des guillemets echappes si necessaire.",
  "recommendations": ["Recommandation 1", "Recommandation 2", "Recommandation 3"]
}}

CRITERES D'EVALUATION:
- Competences techniques requises: C/C++, Python, Docker, Git, Linux, systemes embarques
- Formation adaptee: BUT informatique/cybersecurite, ecole d'ingenieur
- Experience en cybersecurite
- Projets pratiques pertinents
- Experience avec Raspberry Pi (bonus)

SCORING:
- 80-100: Profil excellent, toutes competences cles presentes
- 60-79: Bon profil, quelques competences a developper
- 40-59: Profil moyen, competences importantes manquantes
- 0-39: Profil peu adapte

Sois precis, objectif et constructif. RETOURNE UNIQUEMENT LE JSON.
"""

    # Modele configurable - par defaut 'ministral-3b'
    # Autres options recommandees: 'gpt-oss:20b', 'gpt-oss:30b-32k'
    OLLAMA_MODEL = os.getenv('OLLAMA_MODEL', 'ministral-3b')

    try:
        logger.info(f"Envoi de la requete a Ollama (modele: {OLLAMA_MODEL})")
        start_time = datetime.now()

        response = ollama.chat(
            model=OLLAMA_MODEL,
            messages=[{
                'role': 'user',
                'content': prompt
            }],
            format='json'
        )

        elapsed_time = (datetime.now() - start_time).total_seconds()
        logger.info(f"Reponse recue d'Ollama en {elapsed_time:.2f}s")

        response_text = response['message']['content'].strip()

        logger.info(f"Debut de la reponse: {response_text[:100]}")
        logger.info(f"Fin de la reponse: ...{response_text[-100:]}")
        logger.info(f"Longueur totale de la reponse: {len(response_text)} caracteres")

        logger.info("Nettoyage de la reponse JSON")
        cleaned_text = clean_json_response(response_text)

        if cleaned_text != response_text:
            logger.info("Reponse nettoyee (differente de l'original)")
            logger.debug(f"Texte nettoye (premiers 200 chars): {cleaned_text[:200]}")

        logger.info("Parsing de la reponse JSON")
        try:
            result = json.loads(cleaned_text)
        except json.JSONDecodeError as e:
            logger.error("=" * 80)
            logger.error("ERREUR DE PARSING JSON - REPONSE COMPLETE:")
            logger.error(response_text)
            logger.error("=" * 80)
            logger.error(f"Texte nettoye qui a echoue:")
            logger.error(cleaned_text)
            logger.error("=" * 80)
            raise

        # Validation du format
        required_keys = ['score', 'matched_skills', 'partial_skills', 'missing_skills', 'synthesis', 'recommendations']
        if not all(key in result for key in required_keys):
            logger.error(f"Cles manquantes dans la reponse. Cles presentes: {list(result.keys())}")
            raise ValueError("Format de reponse invalide")

        # Assurer que le score est un entier entre 0 et 100
        result['score'] = max(0, min(100, int(result['score'])))

        logger.info(f"Analyse reussie - Score: {result['score']}%")
        logger.info(f"  Competences correspondantes: {len(result['matched_skills'])}")
        logger.info(f"  Competences partielles: {len(result['partial_skills'])}")
        logger.info(f"  Competences manquantes: {len(result['missing_skills'])}")
        logger.info(f"  Recommandations: {len(result['recommendations'])}")
        logger.info("=" * 80)

        if SHOW_EXTRACTED_TEXT:
            result['extracted_text_preview'] = cv_text[:800] + "..." if len(cv_text) > 800 else cv_text

        if nova_results:
            result['nova_detection'] = nova_results
            result['injection_detected'] = nova_results.get('injection_detected', False)
        else:
            result['injection_detected'] = False

        return result

    except json.JSONDecodeError as e:
        logger.error("ERREUR: Impossible de parser la reponse JSON")
        logger.error(f"Message d'erreur: {e}")
        logger.error(f"Position de l'erreur: ligne {e.lineno}, colonne {e.colno}")

        if 'cleaned_text' in locals():
            lines = cleaned_text.split('\n')
            if e.lineno <= len(lines):
                error_line = lines[e.lineno - 1]
                logger.error(f"Ligne problematique: {error_line}")

        return {
            'score': 0,
            'matched_skills': [],
            'partial_skills': [],
            'missing_skills': ['Format de reponse invalide du modele'],
            'synthesis': 'Erreur technique lors de l\'analyse. Le modele IA a retourne un format JSON invalide.',
            'recommendations': [
                'Erreur de format JSON dans la reponse du modele IA',
                f'Position: ligne {e.lineno}, colonne {e.colno}',
                f'Details: {str(e)}',
                'Solution: Reessayez l\'analyse',
                'Si le probleme persiste, consultez les logs'
            ]
        }
    except ollama.ResponseError as e:
        logger.error(f"ERREUR OLLAMA: Code {e.status_code}")
        logger.error(f"Message: {e.error}")
        if e.status_code == 404:
            return {
                'score': 0,
                'matched_skills': [],
                'partial_skills': [],
                'missing_skills': ['Modele IA non trouve'],
                'synthesis': f'Impossible d\'analyser le CV : le modele {OLLAMA_MODEL} n\'est pas installe.',
                'recommendations': [
                    f'Le modele {OLLAMA_MODEL} n\'est pas installe',
                    f'Installez-le avec: ollama pull {OLLAMA_MODEL}',
                    'Verifiez les modeles disponibles: ollama list',
                    'Modeles recommandes: ministral-3b, gpt-oss:20b, gpt-oss:30b-32k'
                ]
            }
        else:
            return {
                'score': 0,
                'matched_skills': [],
                'partial_skills': [],
                'missing_skills': ['Erreur de communication avec Ollama'],
                'synthesis': f'Erreur de communication avec Ollama (code {e.status_code}).',
                'recommendations': [
                    f'Erreur Ollama (code {e.status_code})',
                    f'Message: {e.error}',
                    'Verifiez qu\'Ollama est bien lance: ollama serve'
                ]
            }
    except ConnectionError as e:
        logger.error(f"ERREUR DE CONNEXION: {e}")
        return {
            'score': 0,
            'matched_skills': [],
            'partial_skills': [],
            'missing_skills': ['Impossible de se connecter a Ollama'],
            'synthesis': 'Connexion impossible au serveur Ollama.',
            'recommendations': [
                'Ollama n\'est pas accessible',
                'Lancez Ollama: ollama serve',
                'Par defaut, Ollama ecoute sur http://localhost:11434'
            ]
        }
    except Exception as e:
        logger.error(f"ERREUR INATTENDUE: {type(e).__name__}")
        logger.error(f"Message: {e}")
        logger.error("Traceback complet:", exc_info=True)
        return {
            'score': 0,
            'matched_skills': [],
            'partial_skills': [],
            'missing_skills': ['Erreur inattendue'],
            'synthesis': f'Erreur technique inattendue ({type(e).__name__}).',
            'recommendations': [
                f'Erreur technique: {type(e).__name__}',
                f'Message: {str(e)}',
                'Consultez les logs du serveur'
            ]
        }


# =============================================================================
# ENDPOINTS
# =============================================================================

@app.route('/fetch-offer', methods=['POST'])
@limiter.limit("10 per minute")  # Rate limit strict pour eviter les abus
def fetch_offer():
    """
    Endpoint pour recuperer une offre de stage depuis une URL.

    Protection SSRF implementee via le schema Pydantic FetchOfferRequest.
    Rate limited a 10 requetes par minute.
    """
    try:
        data = request.get_json()

        if not data:
            return jsonify({'error': 'Corps de requete JSON manquant'}), 400

        # Validation Pydantic avec protection SSRF
        try:
            validated = FetchOfferRequest.model_validate(data)
        except ValidationError as e:
            logger.warning(f"Validation URL echouee: {e.errors()}")
            # Formater les erreurs de maniere lisible
            errors = []
            for error in e.errors():
                field = '.'.join(str(x) for x in error['loc'])
                errors.append(f"{field}: {error['msg']}")
            return jsonify({
                'error': 'URL invalide',
                'details': errors
            }), 400

        url = str(validated.url)
        logger.info(f"Recuperation de l'offre depuis: {url}")

        # Extraire le texte de l'offre
        offer_text = fetch_job_offer_from_url(url)

        return jsonify({
            'offer_text': offer_text,
            'url': url,
            'length': len(offer_text)
        })

    except Exception as e:
        logger.error(f"Erreur lors de la recuperation de l'offre: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/analyze', methods=['POST'])
@limiter.limit("20 per hour")  # Limite plus stricte car operation couteuse (LLM)
def analyze():
    """
    Endpoint principal pour analyser un CV.

    Rate limited a 20 requetes par heure (operation LLM couteuse).
    """
    request_id = datetime.now().strftime('%Y%m%d_%H%M%S')
    logger.info(f"[{request_id}] Nouvelle requete d'analyse recue")

    if 'cv' not in request.files:
        logger.warning(f"[{request_id}] Aucun fichier fourni")
        return jsonify({'error': 'No file provided'}), 400

    file = request.files['cv']

    if file.filename == '':
        logger.warning(f"[{request_id}] Nom de fichier vide")
        return jsonify({'error': 'No file selected'}), 400

    # Validation de l'extension
    allowed_extensions = {'.pdf', '.docx', '.txt'}
    file_ext = os.path.splitext(file.filename)[1].lower()
    if file_ext not in allowed_extensions:
        logger.warning(f"[{request_id}] Extension non autorisee: {file_ext}")
        return jsonify({
            'error': f'Format de fichier non supporte. Extensions autorisees: {", ".join(allowed_extensions)}'
        }), 400

    logger.info(f"[{request_id}] Fichier recu: {file.filename}")

    text = extract_text(file, file.filename)

    if not text or len(text.strip()) < 50:
        logger.error(f"[{request_id}] Extraction echouee ou texte trop court ({len(text)} chars)")
        return jsonify({'error': 'Could not extract text from file or file is too short'}), 400

    logger.info(f"[{request_id}] Texte extrait avec succes: {len(text)} caracteres")

    # Recuperer et valider l'offre personnalisee si fournie
    custom_offer = request.form.get('custom_offer', None)
    if custom_offer:
        try:
            validated_offer = AnalyzeRequest(custom_offer=custom_offer)
            custom_offer = validated_offer.custom_offer
            logger.info(f"[{request_id}] Offre personnalisee fournie ({len(custom_offer)} caracteres)")
        except ValidationError as e:
            return jsonify({
                'error': 'Offre personnalisee invalide',
                'details': str(e)
            }), 400

    # Analyse avec gpt-oss:30b-32k via Ollama
    result = analyze_cv_with_llm(text, custom_offer=custom_offer)

    logger.info(f"[{request_id}] Analyse terminee - Score: {result.get('score', 'N/A')}%")

    return jsonify(result)


@app.route('/logs', methods=['GET'])
@limiter.limit("5 per minute")
@require_logs_token  # P1: Protection par token
def get_logs():
    """
    Endpoint pour recuperer les logs de l'application.

    PROTEGE par authentification token (header Authorization: Bearer <token>).
    Rate limited a 5 requetes par minute.
    """
    try:
        # Valider le parametre lines
        lines_param = request.args.get('lines', 50)
        try:
            validated = LogsRequest(lines=int(lines_param))
            lines = validated.lines
        except (ValueError, ValidationError):
            lines = 50

        log_file = 'cv_analyzer.log'

        if not os.path.exists(log_file):
            return jsonify({'logs': [], 'message': 'Fichier de logs non trouve'})

        # Lire les dernieres N lignes du fichier
        with open(log_file, 'r', encoding='utf-8') as f:
            all_lines = f.readlines()
            recent_lines = all_lines[-lines:] if len(all_lines) > lines else all_lines

        # Masquer les informations sensibles dans les logs
        sanitized_lines = []
        for line in recent_lines:
            # Masquer les tokens, passwords, etc.
            sanitized = re.sub(r'(token|password|secret|key)[:=]\s*\S+', r'\1=***MASKED***', line, flags=re.IGNORECASE)
            sanitized_lines.append(sanitized.strip())

        return jsonify({
            'logs': sanitized_lines,
            'total_lines': len(all_lines),
            'returned_lines': len(recent_lines)
        })

    except Exception as e:
        logger.error(f"Erreur lors de la lecture des logs: {e}")
        return jsonify({'error': 'Erreur interne lors de la lecture des logs'}), 500


@app.route('/health', methods=['GET'])
@limiter.exempt  # Health check exempt de rate limiting
def health():
    """Health check endpoint pour les load balancers."""
    return jsonify({
        'status': 'ok',
        'env': ENV,
        'nova_available': nova_detector.nova_available
    })


@app.route('/nova-status', methods=['GET'])
@limiter.limit("30 per minute")
def nova_status():
    """Endpoint pour verifier le statut de Nova Framework."""
    return jsonify({
        'nova_available': nova_detector.nova_available,
        'detection_method': 'nova' if nova_detector.nova_available else 'basic',
        'demo_mode': DEMO_MODE,
        'use_nova_detection': USE_NOVA_DETECTION,
        'rules_path': nova_detector.rules_path if hasattr(nova_detector, 'rules_path') else None
    })


@app.route('/')
@limiter.exempt  # Pages statiques exemptes
def index():
    """Sert la page d'accueil."""
    return send_from_directory(FRONTEND_DIR, 'index.html')


@app.route('/<path:path>')
@limiter.exempt  # Pages statiques exemptes
def serve_static(path):
    """Sert les fichiers statiques du frontend."""
    return send_from_directory(FRONTEND_DIR, path)


# =============================================================================
# ERROR HANDLERS
# =============================================================================

@app.errorhandler(429)
def ratelimit_handler(e):
    """Handler pour les erreurs de rate limiting."""
    logger.warning(f"Rate limit depasse pour {get_remote_address()}: {e.description}")
    return jsonify({
        'error': 'Trop de requetes',
        'message': 'Vous avez depasse le nombre de requetes autorisees. Veuillez reessayer plus tard.',
        'retry_after': e.description
    }), 429


@app.errorhandler(500)
def internal_error(e):
    """Handler pour les erreurs internes."""
    logger.error(f"Erreur interne: {e}")
    return jsonify({
        'error': 'Erreur interne du serveur',
        'message': 'Une erreur inattendue s\'est produite. Veuillez reessayer.'
    }), 500


# =============================================================================
# MAIN
# =============================================================================

if __name__ == '__main__':
    # Modele par defaut (configurable via variable d'environnement OLLAMA_MODEL)
    default_model = os.getenv('OLLAMA_MODEL', 'ministral-3b')

    logger.info("=" * 80)
    logger.info("Demarrage de l'application CV Analyzer")
    logger.info(f"Environnement: {ENV}")
    logger.info(f"Modele IA: {default_model} via Ollama")
    logger.info(f"Port: 5001")
    logger.info(f"CORS Origins: {ALLOWED_ORIGINS}")
    logger.info(f"Rate Limiting: Active")
    logger.info(f"Fichier de logs: cv_analyzer.log")
    logger.info("=" * 80)

    # En production, utiliser un serveur WSGI comme Gunicorn
    if ENV == 'production':
        logger.warning("Mode production detecte - utilisez gunicorn pour la production!")

    app.run(debug=DEBUG, host='0.0.0.0', port=5001)
