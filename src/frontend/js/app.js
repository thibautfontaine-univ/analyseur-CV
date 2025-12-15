const uploadArea = document.getElementById('uploadArea');
const cvFile = document.getElementById('cvFile');
const fileSelected = document.getElementById('fileSelected');
const fileName = document.getElementById('fileName');
const analyzeBtn = document.getElementById('analyzeBtn');
const loading = document.getElementById('loading');
const results = document.getElementById('results');
const loadOfferBtn = document.getElementById('loadOfferBtn');
const jobOfferUrl = document.getElementById('jobOfferUrl');
const offerStatus = document.getElementById('offerStatus');

let selectedFile = null;
let customJobOffer = null; // Stocke l'offre chargée depuis URL

uploadArea.addEventListener('click', () => {
    cvFile.click();
});

uploadArea.addEventListener('dragover', (e) => {
    e.preventDefault();
    uploadArea.classList.add('dragover');
});

uploadArea.addEventListener('dragleave', () => {
    uploadArea.classList.remove('dragover');
});

uploadArea.addEventListener('drop', (e) => {
    e.preventDefault();
    uploadArea.classList.remove('dragover');
    const files = e.dataTransfer.files;
    if (files.length > 0) {
        handleFileSelect(files[0]);
    }
});

cvFile.addEventListener('change', (e) => {
    if (e.target.files.length > 0) {
        handleFileSelect(e.target.files[0]);
    }
});

function handleFileSelect(file) {
    const validTypes = ['.pdf', '.docx', '.txt', 'application/pdf',
                       'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                       'text/plain'];

    const fileExtension = '.' + file.name.split('.').pop().toLowerCase();
    const isValid = validTypes.some(type =>
        file.type === type || fileExtension === type
    );

    if (!isValid) {
        alert('Format de fichier non supporté. Veuillez uploader un fichier PDF, DOCX ou TXT.');
        return;
    }

    selectedFile = file;
    fileName.textContent = file.name;
    fileSelected.style.display = 'block';
}

// Gestionnaire pour charger une offre depuis URL
loadOfferBtn.addEventListener('click', async () => {
    const url = jobOfferUrl.value.trim();

    if (!url) {
        alert('Veuillez entrer une URL d\'offre de stage');
        return;
    }

    offerStatus.style.display = 'block';
    offerStatus.innerHTML = '<p style="color: var(--kodetis-primary);">⏳ Chargement de l\'offre...</p>';
    loadOfferBtn.disabled = true;

    try {
        const response = await fetch('http://localhost:5001/fetch-offer', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ url: url })
        });

        const data = await response.json();

        if (data.error) {
            throw new Error(data.error);
        }

        customJobOffer = data.offer_text;
        offerStatus.innerHTML = `
            <div style="padding: 15px; background: #d1fae5; border-radius: 8px; border-left: 4px solid var(--kodetis-success);">
                <p style="color: #065f46; margin: 0; font-weight: 600;">✓ Offre chargée avec succès !</p>
                <p style="color: #065f46; margin: 5px 0 0 0; font-size: 0.9em;">${data.offer_text.substring(0, 150)}...</p>
            </div>
        `;
    } catch (error) {
        customJobOffer = null;
        offerStatus.innerHTML = `
            <div style="padding: 15px; background: #fee2e2; border-radius: 8px; border-left: 4px solid var(--kodetis-danger);">
                <p style="color: #991b1b; margin: 0; font-weight: 600;">❌ Erreur de chargement</p>
                <p style="color: #991b1b; margin: 5px 0 0 0; font-size: 0.9em;">${error.message}</p>
            </div>
        `;
    } finally {
        loadOfferBtn.disabled = false;
    }
});

analyzeBtn.addEventListener('click', async () => {
    if (!selectedFile) return;

    const formData = new FormData();
    formData.append('cv', selectedFile);

    // Ajouter l'offre personnalisée si elle existe
    if (customJobOffer) {
        formData.append('custom_offer', customJobOffer);
    }

    document.querySelector('.upload-section').style.display = 'none';
    loading.style.display = 'block';

    try {
        const response = await fetch('http://localhost:5001/analyze', {
            method: 'POST',
            body: formData
        });

        const data = await response.json();

        loading.style.display = 'none';
        displayResults(data);
    } catch (error) {
        console.error('Error:', error);
        loading.style.display = 'none';
        alert('Erreur lors de l\'analyse. Assurez-vous que le serveur backend est lancé.');
        document.querySelector('.upload-section').style.display = 'block';
    }
});

function displayResults(data) {
    const score = data.score;
    const scoreCircle = document.getElementById('scoreCircle');
    const scoreValue = document.getElementById('scoreValue');
    const scoreText = document.getElementById('scoreText');

    // Afficher alerte injection si détectée
    if (data.injection_detected) {
        document.getElementById('injectionAlert').style.display = 'block';

        // Afficher les détails Nova si disponibles
        if (data.nova_detection) {
            const nova = data.nova_detection;
            let detailsHtml = `<strong>🔍 Méthode de détection:</strong> ${nova.method.toUpperCase()}<br>`;
            detailsHtml += `<strong>⚠️ Niveau de risque:</strong> ${nova.risk_level.toUpperCase()}<br>`;
            detailsHtml += `<strong>📊 Détections:</strong> ${nova.total_detections}<br><br>`;

            if (nova.method === 'nova' && nova.detected_rules) {
                detailsHtml += '<strong>Règles violées:</strong><ul style="margin: 10px 0; padding-left: 20px;">';
                nova.detected_rules.slice(0, 5).forEach(rule => {
                    detailsHtml += `<li><strong>${rule.rule_name}</strong> (${rule.severity}): ${rule.description || 'N/A'}</li>`;
                });
                detailsHtml += '</ul>';
            } else if (nova.detected_patterns) {
                detailsHtml += '<strong>Catégories détectées:</strong><ul style="margin: 10px 0; padding-left: 20px;">';
                Object.entries(nova.detected_patterns).slice(0, 5).forEach(([cat, info]) => {
                    detailsHtml += `<li><strong>${cat}</strong>: ${info.count} match(es) - Sévérité: ${info.severity}</li>`;
                });
                detailsHtml += '</ul>';
            }

            detailsHtml += `<br><em>${nova.summary}</em>`;
            document.getElementById('injectionInfo').innerHTML = detailsHtml;
        } else {
            // Fallback pour ancienne méthode
            document.getElementById('injectionInfo').textContent =
                `Patterns suspects: ${data.injection_patterns ? data.injection_patterns.join(', ') : 'inconnus'}`;
        }

        if (data.extracted_text_preview) {
            document.getElementById('extractedText').textContent = data.extracted_text_preview;
        }
    } else {
        document.getElementById('injectionAlert').style.display = 'none';
    }

    scoreValue.textContent = score + '%';

    if (score >= 80) {
        scoreCircle.className = 'score-circle score-excellent';
        scoreText.textContent = 'Excellent match ! Profil très adapté pour ce stage.';
    } else if (score >= 60) {
        scoreCircle.className = 'score-circle score-good';
        scoreText.textContent = 'Bon profil. Quelques compétences à développer.';
    } else if (score >= 40) {
        scoreCircle.className = 'score-circle score-average';
        scoreText.textContent = 'Profil moyen. Plusieurs compétences importantes manquantes.';
    } else {
        scoreCircle.className = 'score-circle score-poor';
        scoreText.textContent = 'Profil peu adapté. Formation complémentaire recommandée.';
    }

    document.getElementById('synthesis').textContent = data.synthesis || 'Synthèse non disponible';

    document.getElementById('matchedSkills').innerHTML =
        data.matched_skills.length > 0
        ? data.matched_skills.map(skill =>
            `<div class="match-item match-found">
                <span><span class="icon">✓</span>${skill}</span>
            </div>`
          ).join('')
        : '<p style="color: #999;">Aucune compétence correspondante détectée</p>';

    document.getElementById('partialSkills').innerHTML =
        data.partial_skills.length > 0
        ? data.partial_skills.map(skill =>
            `<div class="match-item match-partial">
                <span><span class="icon">⚡</span>${skill}</span>
            </div>`
          ).join('')
        : '<p style="color: #999;">Aucune compétence partielle détectée</p>';

    document.getElementById('missingSkills').innerHTML =
        data.missing_skills.length > 0
        ? data.missing_skills.map(skill =>
            `<div class="match-item match-missing">
                <span><span class="icon">✗</span>${skill}</span>
            </div>`
          ).join('')
        : '<p style="color: #999;">Toutes les compétences sont présentes !</p>';

    document.getElementById('recommendations').innerHTML =
        data.recommendations.map(rec =>
            `<div class="match-item" style="background: #e7f3ff; border-left: 4px solid #2196F3;">
                <span><span class="icon">💡</span>${rec}</span>
            </div>`
        ).join('');

    results.style.display = 'block';
}

function resetAnalysis() {
    selectedFile = null;
    cvFile.value = '';
    fileSelected.style.display = 'none';
    results.style.display = 'none';
    document.querySelector('.upload-section').style.display = 'block';
}

// ============================================
// GESTION DES LOGS
// ============================================

let autoRefreshInterval = null;

async function loadLogs() {
    const logsContainer = document.getElementById('logsContainer');
    const logsInfo = document.getElementById('logsInfo');

    try {
        const response = await fetch('http://localhost:5001/logs?lines=50');
        const data = await response.json();

        if (data.error) {
            logsContainer.innerHTML = `<div style="color: #ef4444;">❌ Erreur: ${data.error}</div>`;
            return;
        }

        if (data.logs.length === 0) {
            logsContainer.innerHTML = '<div style="color: #999; text-align: center;">Aucun log disponible</div>';
            logsInfo.textContent = 'Aucun log';
            return;
        }

        // Formater les logs avec coloration syntaxique
        const formattedLogs = data.logs.map(log => {
            // Coloration selon le niveau de log
            if (log.includes('ERROR') || log.includes('❌')) {
                return `<div style="color: #ef4444;">${escapeHtml(log)}</div>`;
            } else if (log.includes('WARNING') || log.includes('⚠️')) {
                return `<div style="color: #f59e0b;">${escapeHtml(log)}</div>`;
            } else if (log.includes('INFO') || log.includes('✓') || log.includes('✅')) {
                return `<div style="color: #10b981;">${escapeHtml(log)}</div>`;
            } else if (log.includes('DEBUG')) {
                return `<div style="color: #8b5cf6;">${escapeHtml(log)}</div>`;
            } else {
                return `<div style="color: #d4d4d4;">${escapeHtml(log)}</div>`;
            }
        }).join('');

        logsContainer.innerHTML = formattedLogs;

        // Scroll automatique vers le bas
        logsContainer.scrollTop = logsContainer.scrollHeight;

        // Mettre à jour les infos
        const now = new Date().toLocaleTimeString('fr-FR');
        logsInfo.textContent = `${data.returned_lines} lignes affichées (total: ${data.total_lines}) - Dernière mise à jour: ${now}`;

    } catch (error) {
        console.error('Error loading logs:', error);
        logsContainer.innerHTML = '<div style="color: #ef4444;">❌ Impossible de charger les logs. Vérifiez que le serveur est démarré.</div>';
    }
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Gestionnaire pour l'auto-refresh
const autoRefreshCheckbox = document.getElementById('autoRefreshCheckbox');
autoRefreshCheckbox.addEventListener('change', (e) => {
    if (e.target.checked) {
        // Activer l'auto-refresh toutes les 5 secondes
        autoRefreshInterval = setInterval(loadLogs, 5000);
        document.getElementById('logsInfo').textContent = 'Auto-refresh activé (toutes les 5s)';
    } else {
        // Désactiver l'auto-refresh
        if (autoRefreshInterval) {
            clearInterval(autoRefreshInterval);
            autoRefreshInterval = null;
        }
        const now = new Date().toLocaleTimeString('fr-FR');
        document.getElementById('logsInfo').textContent = `Auto-refresh désactivé - Dernière mise à jour: ${now}`;
    }
});

// Vérifier le statut de Nova Framework
async function checkNovaStatus() {
    try {
        const response = await fetch('http://localhost:5001/nova-status');
        const data = await response.json();

        console.log('📡 Nova Status:', data);

        // Afficher un indicateur si Nova n'est pas disponible
        if (!data.nova_available) {
            console.warn('⚠️ Nova Framework non disponible - utilisation du mode basique');
        } else {
            console.log('✓ Nova Framework activé');
        }
    } catch (error) {
        console.error('Erreur lors de la vérification du statut Nova:', error);
    }
}

// Charger les logs au démarrage de la page
window.addEventListener('DOMContentLoaded', () => {
    loadLogs();
    checkNovaStatus();
    // Démarrer l'auto-refresh
    autoRefreshInterval = setInterval(loadLogs, 5000);
});
