document.addEventListener('DOMContentLoaded', () => {
    // API Configuration
    let apiKey = localStorage.getItem('torlook_apikey') || '';
    const API_BASE = '/api/v1';

    // UI Elements
    const apiKeyInput = document.getElementById('apikey-input');
    const saveKeyBtn = document.getElementById('save-key-btn');
    const torStatusDot = document.getElementById('tor-status-dot');
    const torStatusText = document.getElementById('tor-status-text');
    const refreshBtn = document.getElementById('refresh-btn');
    
    // Values
    const kpiRiskScore = document.getElementById('kpi-risk-score');
    const kpiRiskLevel = document.getElementById('kpi-risk-level');
    const kpiCircuits = document.getElementById('kpi-circuits');
    const kpiGuards = document.getElementById('kpi-guards');
    const circuitsTbody = document.getElementById('circuits-tbody');
    const guardsTbody = document.getElementById('guards-tbody');
    const streamsTbody = document.getElementById('streams-tbody');
    const recsList = document.getElementById('recommendations-list');
    const toast = document.getElementById('error-toast');

    // Init API Key if exists
    if (apiKey) {
        apiKeyInput.value = '*'.repeat(8);
        fetchData();
    } else {
        showError("Please enter your API Key to connect.");
        torStatusDot.className = 'pulse offline';
        torStatusText.textContent = 'Auth Required';
    }

    // Save API Key
    saveKeyBtn.addEventListener('click', () => {
        const val = apiKeyInput.value.trim();
        if (val && !val.includes('*')) {
            apiKey = val;
            localStorage.setItem('torlook_apikey', apiKey);
            apiKeyInput.value = '*'.repeat(8);
            fetchData();
        }
    });

    refreshBtn.addEventListener('click', fetchData);

    function getHeaders() {
        return { 'X-API-Key': apiKey };
    }

    function showError(msg) {
        toast.textContent = msg;
        toast.classList.remove('hidden');
        setTimeout(() => toast.classList.add('hidden'), 5000);
    }

    async function checkHealth() {
        try {
            const res = await fetch('/health');
            const data = await res.json();
            if (data.status === 'healthy' && data.TorConn) {
                torStatusDot.className = 'pulse online';
                torStatusText.textContent = `Connected (Tor ${data.version})`;
                return true;
            }
        } catch (e) {
            torStatusDot.className = 'pulse offline';
            torStatusText.textContent = 'Disconnected';
        }
        return false;
    }

    async function fetchAnalysis() {
        try {
            const res = await fetch(`${API_BASE}/analyze`, { headers: getHeaders() });
            if (res.status === 401) throw new Error("Unauthorized. Invalid API Key.");
            const data = await res.json();
            
            if (data.success && data.analysis) {
                const a = data.analysis;
                kpiRiskScore.textContent = a.risk_score.toFixed(1);
                kpiRiskLevel.textContent = a.overall_risk;
                
                // Colorizing risk score
                kpiRiskScore.className = 'kpi-value';
                if (a.risk_score > 7) kpiRiskScore.classList.add('danger');
                else if (a.risk_score > 4) kpiRiskScore.classList.add('warning');
                else kpiRiskScore.classList.add('safe');

                // Recs
                if (a.recommendations && a.recommendations.length > 0) {
                    recsList.innerHTML = a.recommendations.map(r => `<li>${r}</li>`).join('');
                } else {
                    recsList.innerHTML = `<li>System appears sound based on current heuristics.</li>`;
                }

                // Sub-analyses
                if (a.circuit_analysis) kpiCircuits.textContent = a.circuit_analysis.total_circuits;
                if (a.guard_analysis) kpiGuards.textContent = a.guard_analysis.total_guards;
            }
        } catch (e) {
            showError(e.message);
        }
    }

    async function fetchCircuits() {
        try {
            const res = await fetch(`${API_BASE}/circuits`, { headers: getHeaders() });
            const data = await res.json();
            if (data.success && data.circuits) {
                if (data.circuits.length === 0) {
                    circuitsTbody.innerHTML = `<tr><td colspan="6" class="text-center">No active circuits.</td></tr>`;
                    return;
                }
                
                circuitsTbody.innerHTML = data.circuits.map(c => {
                    const flagsHTML = (c.security_issues || []).map(iss => `<span class="tag-warning">${iss}</span>`).join(' ');
                    return `
                        <tr>
                            <td>${c.id}</td>
                            <td>${c.status}</td>
                            <td>${c.path ? c.path.length : 0}</td>
                            <td>${c.purpose || 'N/A'}</td>
                            <td>${c.time_created ? new Date(c.time_created).toLocaleTimeString() : 'N/A'}</td>
                            <td>${flagsHTML || '-'}</td>
                        </tr>
                    `;
                }).join('');
            }
        } catch (e) {
            console.error(e);
        }
    }

    async function fetchStreams() {
        try {
            const res = await fetch(`${API_BASE}/streams`, { headers: getHeaders() });
            const data = await res.json();
            if (data.success && data.streams) {
                if (data.streams.length === 0) {
                    streamsTbody.innerHTML = `<tr><td colspan="6" class="text-center">No active application streams.</td></tr>`;
                    return;
                }

                streamsTbody.innerHTML = data.streams.map(s => {
                    const flagsHTML = (s.security_issues || []).map(iss => `<span class="tag-warning">${iss}</span>`).join(' ');
                    const targetHTML = s.target ? `${s.target}:${s.target_port}` : 'Unknown';
                    return `
                        <tr>
                            <td>${s.id}</td>
                            <td>${targetHTML}</td>
                            <td>${s.status}</td>
                            <td>${s.circuit_id || '-'}</td>
                            <td>${s.source_addr || '-'}</td>
                            <td>${flagsHTML || '-'}</td>
                        </tr>
                    `;
                }).join('');
            }
        } catch (e) {
            console.error(e);
        }
    }

    async function fetchGuards() {
        try {
            const res = await fetch(`${API_BASE}/guards`, { headers: getHeaders() });
            const data = await res.json();
            if (data.success && data.guards) {
                if (data.guards.length === 0) {
                    guardsTbody.innerHTML = `<tr><td colspan="5" class="text-center">No guard nodes found.</td></tr>`;
                    return;
                }

                guardsTbody.innerHTML = data.guards.map(g => {
                    const risks = (g.security_risks || []).map(r => `<br><span class="tag-warning" style="margin-top:4px; display:inline-block">${r}</span>`).join('');
                    return `
                        <tr>
                            <td><strong>${g.nickname}</strong></td>
                            <td style="font-family: monospace; font-size: 0.85rem">${g.fingerprint.substring(0, 16)}...</td>
                            <td>${g.ip || 'Unknown'}</td>
                            <td>${g.first_seen ? new Date(g.first_seen).toLocaleDateString() : 'N/A'}</td>
                            <td>${(g.status || []).join(', ')}${risks}</td>
                        </tr>
                    `;
                }).join('');
            }
        } catch (e) {
            console.error(e);
        }
    }

    async function fetchData() {
        const isHealthy = await checkHealth();
        if (isHealthy && apiKey) {
            await Promise.all([
                fetchAnalysis(),
                fetchCircuits(),
                fetchGuards(),
                fetchStreams()
            ]);
        }
    }
});
