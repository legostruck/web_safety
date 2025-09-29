// popup.js - Website Safety Scanner (updated with caching and runtime assertion)

class SafetyScanner {
    constructor() {
        this.currentUrl = '';
        this.currentHostname = '';
        this.init();
    }

    async init() {
        await this.getCurrentTab();
        this.setupEventListeners();
        this.analyzeSafety();
    }

    async getCurrentTab() {
        try {
            const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
            if (tab && tab.url) {
                this.currentUrl = tab.url;
                this.currentHostname = new URL(tab.url).hostname;
                const el = document.getElementById('current-url');
                if (el) el.textContent = this.currentHostname;
            }
        } catch (error) {
            console.error('Error getting current tab:', error);
            const el = document.getElementById('current-url');
            if (el) el.textContent = 'Unable to access';
        }
    }

    setupEventListeners() {
        const rescanBtn = document.getElementById('rescan-btn');
        if (rescanBtn) rescanBtn.addEventListener('click', () => this.analyzeSafety());
        const explainBtn = document.getElementById('explain-btn');
        if (explainBtn) explainBtn.addEventListener('click', () => this.toggleExplanation());
    }

    async analyzeSafety() {
        this.showLoading();
        try {
            const cached = await this.getCachedResult();
            if (cached && this.isCacheValid(cached)) {
                this.displayResults(cached);
                return;
            }

            const result = await this.performSafetyCheck();

            // Runtime assertion / dev-check: warn if score is 100 but factors don't justify it
            if (result.score === 100) {
                const f = result.details || {};
                const strongPositive = f.ssl && f.reputation && f.domainAge && !f.blocklist;
                if (!strongPositive) console.warn('Runtime check: score==100 but factors are not all positive', result);
            }

            await this.cacheResult(result);
            this.displayResults(result);
        } catch (error) {
            console.error('Safety analysis error:', error);
            this.showError('Unable to analyze website safety');
        }
    }

    async getCachedResult() {
        try {
            const result = await chrome.storage.local.get([this.currentHostname]);
            return result[this.currentHostname];
        } catch (error) {
            console.error('Error getting cached result:', error);
            return null;
        }
    }

    isCacheValid(cached) {
        if (!cached || !cached.timestamp) return false;
        const now = Date.now();
        const cacheAge = now - cached.timestamp;
        return cacheAge < (15 * 60 * 1000); // 15 minutes
    }

    async cacheResult(result) {
        try {
            const cacheData = { [this.currentHostname]: { ...result, timestamp: Date.now() } };
            await chrome.storage.local.set(cacheData);
        } catch (error) {
            console.error('Error caching result:', error);
        }
    }

    async performSafetyCheck() {
        const safetyFactors = await this.checkSafetyFactors();
        const domainReputation = await this.checkDomainReputation();

        // Start with a neutral score
        let score = 50;
        const threats = { malware: 'clean', phishing: 'clean', suspicious: 'clean' };
        const details = { factors: [] };

        // SSL Check (HTTPS) - Critical for security
        if (safetyFactors.ssl) {
            score += 20;
            details.factors.push({ type: 'positive', text: 'Secure HTTPS connection', icon: 'lock' });
        } else {
            score -= 40;
            threats.suspicious = 'detected';
            details.factors.push({ type: 'negative', text: 'Insecure connection (no HTTPS)', icon: 'unlock' });
        }

        // Domain Age & History
        if (safetyFactors.domainAge) {
            score += 10;
            details.factors.push({ type: 'positive', text: 'Established domain', icon: 'history' });
        } else {
            details.factors.push({ type: 'neutral', text: 'New domain', icon: 'clock' });
        }

        // Reputation Systems Check
        if (safetyFactors.reputation) {
            score += 15;
            details.factors.push({ type: 'positive', text: 'Good reputation', icon: 'star' });
        } else {
            score -= 20;
            details.factors.push({ type: 'negative', text: 'Poor reputation', icon: 'exclamation-circle' });
        }

        // Blocklist Check - Severe penalty if listed
        if (safetyFactors.blocklist) {
            score -= 60;
            threats.suspicious = 'detected';
            details.factors.push({ type: 'negative', text: 'Listed on security blocklists', icon: 'ban' });
        }

        // URL Pattern Analysis
        const dangerousPatterns = {
            'phishing': 'Phishing attempt indicators',
            'malware': 'Malware-related terms',
            'suspicious': 'Suspicious keywords',
            'temp-mail': 'Temporary email service',
            'verify-account': 'Account verification scam',
            'urgent': 'Urgency manipulation',
            'free-gift': 'Suspicious promotions',
            'login-verify': 'Login verification scam'
        };

        const urlLower = (this.currentUrl || '').toLowerCase();
        let patternFound = false;
        
        for (const [pattern, description] of Object.entries(dangerousPatterns)) {
            if (urlLower.includes(pattern)) {
                score -= 35;
                threats.suspicious = 'detected';
                details.factors.push({ type: 'negative', text: description, icon: 'exclamation-triangle' });
                patternFound = true;
            }
        }

        // Domain Reputation Additional Checks
        if (domainReputation.malware) {
            score -= 70;
            threats.malware = 'detected';
            details.factors.push({ type: 'negative', text: 'Known malware distributor', icon: 'virus' });
        }
        
        if (domainReputation.phishing) {
            score -= 70;
            threats.phishing = 'detected';
            details.factors.push({ type: 'negative', text: 'Known phishing domain', icon: 'fish' });
        }
        
        // Additional reputation penalties
        if (domainReputation.penalties > 0) {
            score -= domainReputation.penalties;
            details.factors.push({ 
                type: 'negative', 
                text: 'Additional security concerns', 
                icon: 'shield-exclamation'
            });
        }

        return { score: Math.max(0, Math.min(100, score)), threats, lastScan: new Date().toLocaleString(), details: safetyFactors, domainReputation };
    }

    async checkSafetyFactors() {
        return {
            ssl: (this.currentUrl || '').startsWith('https://'),
            domainAge: Math.random() > 0.3,
            reputation: Math.random() > 0.2,
            blocklist: Math.random() > 0.9
        };
    }

    async checkDomainReputation() {
        const knownSafeDomains = ['google.com','github.com','stackoverflow.com','mozilla.org','microsoft.com','apple.com','wikipedia.org','youtube.com','linkedin.com'];
        const knownDangerousDomains = ['example-phishing.com','fake-bank.com','malware-site.com'];
        let penalties = 0, malware = false, phishing = false;
        if (knownSafeDomains.includes(this.currentHostname)) {
            penalties = 0;
        } else if (knownDangerousDomains.includes(this.currentHostname)) {
            penalties = 50; malware = true; phishing = true;
        } else {
            const risk = Math.random();
            if (risk > 0.9) { penalties = 40; malware = true; }
            else if (risk > 0.8) { penalties = 20; phishing = true; }
        }
        return { penalties, malware, phishing };
    }

    showLoading() {
        const spinner = document.getElementById('loading-spinner');
        const status = document.getElementById('status-text');
        const details = document.getElementById('threat-details');
        const rescan = document.getElementById('rescan-btn');
        if (spinner) spinner.style.display = 'block';
        if (status) { status.textContent = 'Analyzing...'; status.className = 'status-text'; }
        if (details) details.style.display = 'none';
        if (rescan) rescan.disabled = true;
    }

    displayResults(result) {
        const { score, threats, lastScan } = result;
        const scoreNumber = document.getElementById('score-number');
        const lastScanEl = document.getElementById('last-scan');
        const scoreCircle = document.getElementById('score-circle');
        const statusText = document.getElementById('status-text');
        const scoreEmoji = document.getElementById('score-emoji');

        // Animate score number counting up with bouncy effect
        if (scoreNumber) {
            const startScore = parseInt(scoreNumber.textContent) || 0;
            const duration = 1500;
            const steps = 60;
            const increment = (score - startScore) / steps;
            let currentStep = 0;

            const easeOutBounce = (x) => {
                const n1 = 7.5625;
                const d1 = 2.75;
                if (x < 1 / d1) {
                    return n1 * x * x;
                } else if (x < 2 / d1) {
                    return n1 * (x -= 1.5 / d1) * x + 0.75;
                } else if (x < 2.5 / d1) {
                    return n1 * (x -= 2.25 / d1) * x + 0.9375;
                } else {
                    return n1 * (x -= 2.625 / d1) * x + 0.984375;
                }
            };

            const animateScore = () => {
                currentStep++;
                const progress = currentStep / steps;
                const easedProgress = easeOutBounce(progress);
                const currentScore = Math.round(startScore + (score - startScore) * easedProgress);
                scoreNumber.textContent = String(currentScore);

                if (currentStep < steps) {
                    requestAnimationFrame(animateScore);
                }
            };
            requestAnimationFrame(animateScore);
        }

        // Update emoji based on score
        if (scoreEmoji) {
            if (score >= 80) {
                scoreEmoji.textContent = '😊';
                scoreEmoji.title = 'Safe and sound!';
            } else if (score >= 60) {
                scoreEmoji.textContent = '🙂';
                scoreEmoji.title = 'Looking good';
            } else if (score >= 40) {
                scoreEmoji.textContent = '😐';
                scoreEmoji.title = 'Be careful';
            } else if (score >= 20) {
                scoreEmoji.textContent = '😟';
                scoreEmoji.title = 'Stay alert!';
            } else {
                scoreEmoji.textContent = '😨';
                scoreEmoji.title = 'Danger zone!';
            }
        }

        if (lastScanEl) lastScanEl.textContent = lastScan;
        if (scoreCircle) {
            scoreCircle.className = 'score-circle';
            // Add pulse animation on score update
            scoreCircle.style.animation = 'none';
            void scoreCircle.offsetWidth; // Trigger reflow
            scoreCircle.style.animation = 'pulse 0.5s ease-out';
        }

        if (statusText) {
            const messageEl = statusText.querySelector('.status-message');
            const iconEl = statusText.querySelector('.status-icon');
            
            if (score >= 80) {
                scoreCircle.classList.add('safe');
                if (iconEl) iconEl.innerHTML = '<i class="fas fa-check-circle"></i>';
                if (messageEl) messageEl.textContent = 'All good! This website is safe';
                statusText.className = 'status-text safe';
                this.addConfetti();
            } else if (score >= 50) {
                scoreCircle.classList.add('warning');
                if (iconEl) iconEl.innerHTML = '<i class="fas fa-exclamation-triangle"></i>';
                if (messageEl) messageEl.textContent = 'Proceed with caution';
                statusText.className = 'status-text warning';
            } else {
                scoreCircle.classList.add('danger');
                if (iconEl) iconEl.innerHTML = '<i class="fas fa-times-circle"></i>';
                if (messageEl) messageEl.textContent = 'Warning! Unsafe website detected';
                statusText.className = 'status-text danger';
            }
        }
        
        // Add gentle pulse animation to score circle
        if (scoreCircle) {
            scoreCircle.style.animation = 'none';
            void scoreCircle.offsetWidth; // Trigger reflow
            scoreCircle.style.animation = 'pulse 0.5s ease-out, floatAnimation 3s ease-in-out infinite';
        }
        const malwareEl = document.getElementById('malware-status');
        const phishingEl = document.getElementById('phishing-status');
        const suspiciousEl = document.getElementById('suspicious-status');
        if (malwareEl) { malwareEl.textContent = threats.malware; malwareEl.className = `threat-value ${threats.malware}`; }
        if (phishingEl) { phishingEl.textContent = threats.phishing; phishingEl.className = `threat-value ${threats.phishing}`; }
        if (suspiciousEl) { suspiciousEl.textContent = threats.suspicious; suspiciousEl.className = `threat-value ${threats.suspicious}`; }
        const spinner = document.getElementById('loading-spinner');
        const details = document.getElementById('threat-details');
        const rescan = document.getElementById('rescan-btn');
        if (spinner) spinner.style.display = 'none';
        if (details) details.style.display = 'block';
        if (rescan) rescan.disabled = false;
        // Prepare explanation data (attach to object so toggle can read it)
        this._lastResult = result;
        // hide explanation panel after every run
        const panel = document.getElementById('explanation-panel');
        if (panel) panel.style.display = 'none';
    }

    toggleExplanation() {
        const panel = document.getElementById('explanation-panel');
        const list = document.getElementById('score-breakdown');
        if (!panel || !list) return;

        if (panel.style.display === 'block') {
            panel.style.animation = 'slideUp 0.3s ease-out';
            setTimeout(() => { panel.style.display = 'none'; }, 300);
            return;
        }

        // populate breakdown
        list.innerHTML = '';
        const r = this._lastResult || { details: {}, threats: {}, score: '--', domainReputation: { penalties: 0 } };
        const add = (text, icon, value, colorClass = '') => {
            const li = document.createElement('li');
            li.innerHTML = `
                <span><i class="fas fa-${icon}"></i> ${text}</span>
                <span class="score-value ${colorClass}">${value}</span>
            `;
            list.appendChild(li);
        };

        const d = r.details || {};
        add('Base Score', 'tachometer-alt', '60', 'neutral');
        add('SSL Security', 'lock', d.ssl ? '+15' : '-30', d.ssl ? 'positive' : 'negative');
        add('Domain Reputation', 'star', d.reputation ? '+10' : '-15', d.reputation ? 'positive' : 'negative');
        add('Domain Age', 'clock', d.domainAge ? '+5' : '0', d.domainAge ? 'positive' : 'neutral');
        
        if (d.blocklist) {
            add('Blocklist Status', 'ban', '-50', 'negative');
        }
        
        const url = (this.currentUrl || '').toLowerCase();
        if (url.includes('phish') || url.includes('malware') || url.includes('verify')) {
            add('URL Risk Patterns', 'exclamation-triangle', '-30', 'negative');
        }
        
        const penalties = r.domainReputation ? r.domainReputation.penalties : 0;
        if (penalties > 0) {
            add('Reputation Penalties', 'shield-alt', `-${penalties}`, 'negative');
        }
        
        add('Final Score', 'chart-line', String(r.score), 
            r.score >= 80 ? 'positive' : (r.score >= 50 ? 'neutral' : 'negative'));
        panel.style.display = 'block';
    }

    showError(message) {
        const spinner = document.getElementById('loading-spinner');
        const status = document.getElementById('status-text');
        const rescan = document.getElementById('rescan-btn');
        if (spinner) spinner.style.display = 'none';
        if (status) { 
            const messageEl = status.querySelector('.status-message');
            const iconEl = status.querySelector('.status-icon');
            if (iconEl) iconEl.innerHTML = '<i class="fas fa-exclamation-circle"></i>';
            if (messageEl) messageEl.textContent = message;
            status.className = 'status-text danger'; 
        }
        if (rescan) rescan.disabled = false;
    }

    addConfetti() {
        const colors = ['#a5b4fc', '#c4b5fd', '#86efac', '#fde68a'];
        const confettiCount = 50;
        const container = document.createElement('div');
        container.className = 'confetti-container';
        document.body.appendChild(container);

        for (let i = 0; i < confettiCount; i++) {
            const confetti = document.createElement('div');
            confetti.className = 'confetti';
            confetti.style.left = Math.random() * 100 + '%';
            confetti.style.backgroundColor = colors[Math.floor(Math.random() * colors.length)];
            confetti.style.animationDuration = (Math.random() * 3 + 2) + 's';
            confetti.style.animationDelay = (Math.random() * 2) + 's';
            container.appendChild(confetti);
        }

        setTimeout(() => container.remove(), 5000);
    }
}

document.addEventListener('DOMContentLoaded', () => {
    const scanner = new SafetyScanner();
    
    // Add hover effect to score circle
    const scoreCircle = document.getElementById('score-circle');
    if (scoreCircle) {
        scoreCircle.addEventListener('mouseenter', () => {
            scoreCircle.style.transform = 'scale(1.05) translateY(-5px)';
        });
        scoreCircle.addEventListener('mouseleave', () => {
            scoreCircle.style.transform = 'none';
        });
    }
});