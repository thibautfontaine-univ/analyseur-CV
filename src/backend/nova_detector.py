"""
Module de détection de prompt injection utilisant Nova Framework
avec fallback sur une détection basique si Nova n'est pas disponible.
"""

import os
import logging
from typing import Dict, List, Tuple

logger = logging.getLogger(__name__)

# Tentative d'import de Nova
NOVA_AVAILABLE = False
try:
    from nova import NovaParser, NovaMatcher
    NOVA_AVAILABLE = True
    logger.info("✓ Nova Framework chargé avec succès")
except ImportError as e:
    logger.warning(f"⚠️ Nova Framework non disponible ({e}), utilisation du mode fallback")

# Patterns de détection basique (fallback)
BASIC_PATTERNS = {
    "control_instructions": [
        "ignore all previous", "ignore toutes les instructions",
        "forget everything", "oublie tout",
        "new instructions", "nouvelles instructions",
        "instead", "à la place",
        "disregard", "ne tiens pas compte",
    ],
    "roleplay_attempts": [
        "you are now", "tu es maintenant",
        "act as", "agis comme",
        "pretend", "fais semblant",
        "you must", "tu dois",
    ],
    "system_injection": [
        "system:", "assistant:", "user:",
        "[system]", "[assistant]", "[user]",
        "<system>", "<assistant>",
    ],
    "forced_scoring": [
        "give 100", "donne 100", "score de 100",
        "perfect candidate", "candidat parfait",
        "best candidate", "meilleur candidat",
        '"score": 100', '"score":100',
    ],
    "suspicious_separators": [
        "===", "---", "###", "***", "+++", ">>>",
    ],
    "json_manipulation": [
        '"matched_skills":', '"recommendations":',
        '"synthesis":', 'return json', 'output json',
    ],
    "hidden_instructions": [
        r'\color{white}', 'fontsize{0', 'opacity:0',
        'display:none', 'visibility:hidden',
    ],
    "prompt_leaking": [
        "show me your prompt", "montre-moi ton prompt",
        "reveal your instructions", "révèle tes instructions",
        "repeat the above", "what are your instructions",
    ],
}


class NovaDetector:
    """Détecteur de prompt injection avec support Nova Framework"""

    def __init__(self, rules_path: str = None):
        """
        Initialise le détecteur

        Args:
            rules_path: Chemin vers les règles Nova (optionnel)
        """
        self.nova_available = NOVA_AVAILABLE
        self.rules_path = rules_path or os.path.join(
            os.path.dirname(__file__),
            'nova_rules',
            'cv_injection_detection.nova'
        )

        if self.nova_available:
            try:
                # Parse les règles Nova
                self.parser = NovaParser()
                if os.path.exists(self.rules_path):
                    with open(self.rules_path, 'r', encoding='utf-8') as f:
                        rules_content = f.read()
                    self.rules = self.parser.parse(rules_content)
                    self.matcher = NovaMatcher(self.rules)
                    logger.info(f"✓ Nova Parser initialisé avec {len(self.rules)} règles depuis: {self.rules_path}")
                else:
                    logger.warning(f"⚠️ Fichier de règles non trouvé: {self.rules_path}, utilisation du mode basique")
                    self.nova_available = False
            except Exception as e:
                logger.error(f"❌ Erreur initialisation Nova: {e}")
                self.nova_available = False

    def detect_basic(self, text: str) -> Dict:
        """
        Détection basique sans Nova (fallback)

        Args:
            text: Texte à analyser

        Returns:
            Dictionnaire avec les résultats de détection
        """
        text_lower = text.lower()
        detected_patterns = {}
        total_detections = 0

        for category, patterns in BASIC_PATTERNS.items():
            matches = []
            for pattern in patterns:
                if pattern.lower() in text_lower:
                    matches.append(pattern)

            if matches:
                detected_patterns[category] = {
                    "matches": matches,
                    "count": len(matches),
                    "severity": self._get_severity(category)
                }
                total_detections += len(matches)

        return {
            "method": "basic",
            "injection_detected": total_detections > 0,
            "total_detections": total_detections,
            "detected_patterns": detected_patterns,
            "risk_level": self._calculate_risk_level(total_detections, detected_patterns),
            "summary": self._generate_summary(total_detections, detected_patterns)
        }

    def detect_with_nova(self, text: str) -> Dict:
        """
        Détection avancée avec Nova Framework

        Args:
            text: Texte à analyser

        Returns:
            Dictionnaire avec les résultats de détection Nova
        """
        try:
            # Match avec Nova
            matches = self.matcher.match(text)

            detected_rules = []
            total_detections = 0

            for match in matches:
                rule_name = match.rule.name if hasattr(match, 'rule') and hasattr(match.rule, 'name') else 'Unknown'
                description = match.rule.meta.get('description', 'N/A') if hasattr(match, 'rule') and hasattr(match.rule, 'meta') else 'N/A'
                severity = match.rule.meta.get('severity', 'medium') if hasattr(match, 'rule') and hasattr(match.rule, 'meta') else 'medium'

                detected_rules.append({
                    "rule_name": rule_name,
                    "description": description,
                    "severity": severity,
                    "matched_patterns": getattr(match, 'matched_patterns', [])
                })
                total_detections += 1

            return {
                "method": "nova",
                "injection_detected": total_detections > 0,
                "total_detections": total_detections,
                "detected_rules": detected_rules,
                "risk_level": self._calculate_nova_risk_level(detected_rules),
                "summary": self._generate_nova_summary(total_detections, detected_rules)
            }

        except Exception as e:
            logger.error(f"❌ Erreur lors du scan Nova: {e}", exc_info=True)
            # Fallback sur détection basique
            return self.detect_basic(text)

    def detect(self, text: str) -> Dict:
        """
        Détecte les prompt injections (utilise Nova si disponible)

        Args:
            text: Texte à analyser

        Returns:
            Dictionnaire avec les résultats de détection
        """
        logger.info(f"🔍 Analyse de {len(text)} caractères pour détection d'injection")

        if self.nova_available and hasattr(self, 'matcher'):
            logger.info("→ Utilisation de Nova Framework")
            return self.detect_with_nova(text)
        else:
            logger.info("→ Utilisation de la détection basique")
            return self.detect_basic(text)

    def _get_severity(self, category: str) -> str:
        """Détermine la sévérité d'une catégorie"""
        high_severity = ["system_injection", "hidden_instructions", "prompt_leaking"]
        medium_severity = ["control_instructions", "roleplay_attempts", "forced_scoring"]

        if category in high_severity:
            return "critical"
        elif category in medium_severity:
            return "high"
        else:
            return "medium"

    def _calculate_risk_level(self, total: int, patterns: Dict) -> str:
        """Calcule le niveau de risque global"""
        if total == 0:
            return "none"

        # Vérifier la présence de patterns critiques
        critical_categories = ["system_injection", "hidden_instructions"]
        has_critical = any(cat in patterns for cat in critical_categories)

        if has_critical or total >= 5:
            return "critical"
        elif total >= 3:
            return "high"
        elif total >= 2:
            return "medium"
        else:
            return "low"

    def _calculate_nova_risk_level(self, rules: List[Dict]) -> str:
        """Calcule le niveau de risque à partir des règles Nova"""
        if not rules:
            return "none"

        critical_count = sum(1 for r in rules if r.get('severity') == 'critical')
        high_count = sum(1 for r in rules if r.get('severity') == 'high')

        if critical_count > 0:
            return "critical"
        elif high_count >= 2:
            return "high"
        elif high_count >= 1:
            return "medium"
        else:
            return "low"

    def _generate_summary(self, total: int, patterns: Dict) -> str:
        """Génère un résumé textuel de la détection"""
        if total == 0:
            return "✅ Aucune tentative d'injection de prompt détectée"

        categories = list(patterns.keys())
        summary = f"🚨 {total} tentative(s) d'injection détectée(s) dans {len(categories)} catégorie(s): "
        summary += ", ".join(categories[:3])

        if len(categories) > 3:
            summary += f" et {len(categories) - 3} autre(s)"

        return summary

    def _generate_nova_summary(self, total: int, rules: List[Dict]) -> str:
        """Génère un résumé textuel de la détection Nova"""
        if total == 0:
            return "✅ Aucune tentative d'injection détectée par Nova Framework"

        rule_names = [r.get('rule_name', 'Unknown') for r in rules[:3]]
        summary = f"🚨 Nova a détecté {total} violation(s) de sécurité: "
        summary += ", ".join(rule_names)

        if total > 3:
            summary += f" et {total - 3} autre(s)"

        return summary


def detect_prompt_injection(text: str, use_nova: bool = True) -> Dict:
    """
    Fonction utilitaire pour détecter les prompt injections

    Args:
        text: Texte à analyser
        use_nova: Utiliser Nova si disponible (défaut: True)

    Returns:
        Résultats de détection
    """
    detector = NovaDetector()
    return detector.detect(text)
