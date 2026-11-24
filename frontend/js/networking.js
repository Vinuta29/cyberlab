/**
 * CYBERLAB — Networking Learning Module (Member 4)
 * 
 * Interactive simulations covering:
 * 1. IP Addressing and Ports
 * 2. DNS Resolution (Topic 2)
 * 3. HTTP Request/Response (Topic 3)
 * 4. TCP 3-Way Handshake (Topic 4)
 * 5. TCP vs UDP (Topic 5)
 * 6. Quiz Integration with Backend
 */

// --- Database of Common Ports & Services ---
const PORT_DATABASE = {
    21: {
        service: 'FTP (File Transfer Protocol)',
        protocol: 'TCP',
        secure: false,
        desc: 'Transmits credentials and files in unencrypted plain text. Highly vulnerable to packet sniffing. Modern replacement is SFTP or FTPS.'
    },
    22: {
        service: 'SSH (Secure Shell)',
        protocol: 'TCP',
        secure: true,
        desc: 'Provides secure, encrypted terminal access and file transfers over an insecure network using strong public-key cryptography.'
    },
    25: {
        service: 'SMTP (Simple Mail Transfer Protocol)',
        protocol: 'TCP',
        secure: false,
        desc: 'Standard protocol for transmitting email messages between mail servers. Historically unencrypted; upgraded with STARTTLS.'
    },
    53: {
        service: 'DNS (Domain Name System)',
        protocol: 'UDP / TCP',
        secure: false,
        desc: 'Translates domain names (google.com) to IP addresses. Uses UDP for fast single-packet queries. Traditionally plain text (vulnerable to spoofing).'
    },
    80: {
        service: 'HTTP (Hypertext Transfer Protocol)',
        protocol: 'TCP',
        secure: false,
        desc: 'Transmits web pages in plain text. Vulnerable to interception, session hijacking, and Man-in-the-Middle (MitM) eavesdropping.'
    },
    443: {
        service: 'HTTPS (HTTP over TLS/SSL)',
        protocol: 'TCP',
        secure: true,
        desc: 'Secures web browsing with end-to-end TLS encryption. Protects credentials, session cookies, and data integrity between browser and server.'
    },
    3000: {
        service: 'CYBERLAB Development Server',
        protocol: 'TCP',
        secure: false,
        desc: 'Our Node.js / Express development port! Serves frontend files and handles JSON API traffic on localhost.'
    },
    8080: {
        service: 'HTTP Alternate / Web Proxy',
        protocol: 'TCP',
        secure: false,
        desc: 'Commonly used as an alternate port for local web development, caching proxies, or application servers like Tomcat.'
    }
};

/**
 * Switch Subtopic Tabs within the Networking Module
 */
function switchNetworkingTopic(topicId) {
    const tabs = document.querySelectorAll('.subtopic-btn');
    tabs.forEach(tab => tab.classList.remove('active'));

    const contents = document.querySelectorAll('.networking-topic-content');
    contents.forEach(content => content.style.display = 'none');

    const activeTab = document.getElementById(`subnav-${topicId}`);
    const activeContent = document.getElementById(`topic-${topicId}`);

    if (activeTab) activeTab.classList.add('active');
    if (activeContent) activeContent.style.display = 'block';
}

/**
 * TOPIC 1: IP Addressing Analysis
 */
function analyzeIP() {
    const ipInput = document.getElementById('ip-input');
    const badge = document.getElementById('ip-type-badge');
    const octetsGrid = document.getElementById('octets-grid');
    const explanation = document.getElementById('ip-explanation');
    const dispDestSocket = document.getElementById('disp-dest-socket');

    const ip = ipInput.value.trim();
    const parts = ip.split('.');

    // Validation: Exactly 4 octets, all numeric, 0-255
    const isValid = parts.length === 4 && parts.every(part => {
        if (!/^\d+$/.test(part)) return false;
        const num = parseInt(part, 10);
        return num >= 0 && num <= 255;
    });

    if (!isValid) {
        badge.className = 'card-badge badge-invalid';
        badge.textContent = 'INVALID IPv4 FORMAT';
        octetsGrid.innerHTML = `
            <div style="grid-column: 1 / -1; text-align: center; color: var(--accent-red); padding: 1.5rem;">
                ⚠️ Invalid IPv4 address. Must consist of four decimal numbers between 0 and 255 separated by dots (e.g. 192.168.1.1).
            </div>
        `;
        explanation.innerHTML = '<strong>Error:</strong> IPv4 addresses must be exactly 32 bits (4 octets). Each octet cannot exceed 255.';
        return;
    }

    const octetNums = parts.map(p => parseInt(p, 10));

    // Render 4 Octet Cards with 8-bit binary representation
    octetsGrid.innerHTML = octetNums.map((num, idx) => {
        const binary = num.toString(2).padStart(8, '0');
        return `
            <div class="octet-card">
                <div class="octet-label">Octet ${idx + 1} (8 Bits)</div>
                <div class="octet-decimal">${num}</div>
                <div class="octet-binary">${binary}</div>
            </div>
        `;
    }).join('');

    // Determine Scope and Classification (RFC 1918 & Standards)
    let scopeType = '';
    let badgeClass = '';
    let details = '';

    const first = octetNums[0];
    const second = octetNums[1];

    if (first === 127) {
        scopeType = 'LOOPBACK / LOCALHOST';
        badgeClass = 'badge-loopback';
        details = '<strong>Loopback Address (127.0.0.1):</strong> Points directly back to your own computer. Packets never leave your operating system network stack.';
    } else if (first === 10) {
        scopeType = 'PRIVATE CLASS A (RFC 1918)';
        badgeClass = 'badge-private';
        details = '<strong>Private IP (10.0.0.0/8):</strong> Used in large enterprise networks and cloud VPCs. Cannot be routed directly on the public Internet; requires NAT (Network Address Translation).';
    } else if (first === 172 && second >= 16 && second <= 31) {
        scopeType = 'PRIVATE CLASS B (RFC 1918)';
        badgeClass = 'badge-private';
        details = '<strong>Private IP (172.16.0.0/12):</strong> Common in data centers, Docker container networks, and corporate subnets. Not routable on the public Internet.';
    } else if (first === 192 && second === 168) {
        scopeType = 'PRIVATE CLASS C (RFC 1918)';
        badgeClass = 'badge-private';
        details = '<strong>Private IP (192.168.0.0/16):</strong> The universal default for home Wi-Fi routers and small office LANs. Provides safe, isolated local addressing.';
    } else if (first === 169 && second === 254) {
        scopeType = 'LINK-LOCAL / APIPA';
        badgeClass = 'badge-loopback';
        details = '<strong>Link-Local (Automatic Private IP):</strong> Assigned by the OS when a DHCP server fails to respond. Only works between devices on the same physical wire.';
    } else if (first >= 224 && first <= 239) {
        scopeType = 'MULTICAST';
        badgeClass = 'badge-loopback';
        details = '<strong>Multicast (Class D):</strong> Used for one-to-many packet streaming (video streams, network routing protocol updates).';
    } else {
        scopeType = 'PUBLIC INTERNET IP';
        badgeClass = 'badge-public';
        details = '<strong>Public IP:</strong> Globally unique address assigned by an Internet Service Provider (ISP). Directly routable across worldwide routers on the public internet backbone.';
    }

    badge.className = `card-badge ${badgeClass}`;
    badge.textContent = scopeType;
    explanation.innerHTML = details;

    // Update the visual packet socket display
    const currentPort = document.getElementById('port-input').value || '443';
    if (dispDestSocket) {
        dispDestSocket.textContent = `${ip}:${currentPort}`;
    }
}

/**
 * Load IP Preset button handler
 */
function loadIPPreset(ip) {
    const input = document.getElementById('ip-input');
    if (input) {
        input.value = ip;
        analyzeIP();
    }
}

/**
 * TOPIC 1: Port & Service Inspector
 */
function inspectPort() {
    const portInput = document.getElementById('port-input');
    const badge = document.getElementById('port-security-badge');
    const dispDestSocket = document.getElementById('disp-dest-socket');
    const dispServiceName = document.getElementById('disp-service-name');
    const dispTransportProto = document.getElementById('disp-transport-proto');
    const detailsBox = document.getElementById('port-details-box');
    const ipInput = document.getElementById('ip-input');

    const port = parseInt(portInput.value, 10);

    if (isNaN(port) || port < 0 || port > 65535) {
        badge.className = 'card-badge badge-invalid';
        badge.textContent = 'INVALID PORT';
        detailsBox.innerHTML = '<strong>Error:</strong> Port numbers must be 16-bit integers between <strong>0 and 65,535</strong>.';
        return;
    }

    const currentIP = ipInput.value.trim() || '93.184.216.34';
    dispDestSocket.textContent = `${currentIP}:${port}`;

    const info = PORT_DATABASE[port];

    if (info) {
        badge.className = `card-badge ${info.secure ? 'badge-secure' : 'badge-insecure'}`;
        badge.textContent = info.secure ? 'SECURE SERVICE' : 'UNENCRYPTED SERVICE';
        dispServiceName.textContent = info.service;
        dispTransportProto.textContent = `${info.protocol} Transport`;

        detailsBox.innerHTML = `
            <strong>Service:</strong> ${info.service} &bull; <strong>Protocol:</strong> ${info.protocol}<br>
            <strong>Security Evaluation:</strong> ${info.desc}
        `;
    } else {
        // Categorize standard port ranges
        let rangeCategory = '';
        if (port < 1024) {
            rangeCategory = 'Well-Known System Port (0 - 1023)';
        } else if (port <= 49151) {
            rangeCategory = 'Registered User Port (1024 - 49151)';
        } else {
            rangeCategory = 'Dynamic / Ephemeral Client Port (49152 - 65535)';
        }

        badge.className = 'card-badge badge-private';
        badge.textContent = 'CUSTOM PORT';
        dispServiceName.textContent = `Custom Service (Port ${port})`;
        dispTransportProto.textContent = 'TCP/UDP Transport';

        detailsBox.innerHTML = `
            <strong>Port Category:</strong> ${rangeCategory}<br>
            <strong>Note:</strong> Not a predefined standard service in our educational database. Applications can bind to custom ports to listen for network connections.
        `;
    }
}

/**
 * Load Port Preset button handler
 */
function loadPortPreset(port) {
    const input = document.getElementById('port-input');
    if (input) {
        input.value = port;
        inspectPort();
    }
}

/**
 * QUIZ INTEGRATION: Load Questions from Backend API
 */
let loadedQuestions = [];

async function loadNetworkingQuiz() {
    const area = document.getElementById('quiz-questions-area');
    const submitBar = document.getElementById('quiz-submit-bar');
    const scoreDisplay = document.getElementById('quiz-score-display');

    scoreDisplay.style.display = 'none';
    area.innerHTML = '<p style="text-align: center; color: var(--text-muted); padding: 1.5rem;">Loading questions from backend API...</p>';

    try {
        const response = await fetch('/api/quizzes/networking');
        if (!response.ok) throw new Error('Failed to load quiz from API');

        const data = await response.json();
        loadedQuestions = data.questions;

        area.innerHTML = loadedQuestions.map((q, qIndex) => `
            <div class="quiz-question-card">
                <div class="quiz-question-text">${qIndex + 1}. ${q.question}</div>
                <div class="quiz-options">
                    ${q.options.map((opt, optIndex) => `
                        <label class="quiz-option-label">
                            <input type="radio" name="quiz-${q.id}" value="${optIndex}">
                            <span>${opt}</span>
                        </label>
                    `).join('')}
                </div>
            </div>
        `).join('');

        submitBar.style.display = 'block';

    } catch (err) {
        area.innerHTML = `<p style="color: var(--accent-red); text-align: center;">Error loading quiz: ${err.message}</p>`;
    }
}

/**
 * QUIZ INTEGRATION: Submit Answers to Backend API
 */
async function submitNetworkingQuiz() {
    const scoreDisplay = document.getElementById('quiz-score-display');
    const answers = [];

    // Collect user selections
    for (const q of loadedQuestions) {
        const selected = document.querySelector(`input[name="quiz-${q.id}"]:checked`);
        if (!selected) {
            alert(`Please answer question: "${q.question}"`);
            return;
        }
        answers.push({
            questionId: q.id,
            selectedIndex: parseInt(selected.value, 10)
        });
    }

    try {
        const response = await fetch('/api/quizzes/networking/attempts', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ answers })
        });

        if (!response.ok) {
            const errData = await response.json();
            throw new Error(errData.error || 'Submission failed');
        }

        const result = await response.json();

        scoreDisplay.style.display = 'block';
        if (result.percentage >= 75) {
            scoreDisplay.className = 'quiz-score-banner score-banner-success';
            scoreDisplay.innerHTML = `
                <h3 style="font-size: 1.25rem; font-weight: 700; margin-bottom: 0.5rem;">🎉 Outstanding Work!</h3>
                <p>You scored <strong>${result.score} / ${result.totalQuestions}</strong> (${result.percentage}%).</p>
                <p style="font-size: 0.85rem; margin-top: 0.25rem;">Your attempt and best score have been saved to the database!</p>
            `;
        } else {
            scoreDisplay.className = 'quiz-score-banner score-banner-partial';
            scoreDisplay.innerHTML = `
                <h3 style="font-size: 1.25rem; font-weight: 700; margin-bottom: 0.5rem;">Good Effort!</h3>
                <p>You scored <strong>${result.score} / ${result.totalQuestions}</strong> (${result.percentage}%).</p>
                <p style="font-size: 0.85rem; margin-top: 0.25rem;">Review the topics and try again to improve your score.</p>
            `;
        }

    } catch (err) {
        alert('Error submitting quiz: ' + err.message);
    }
}

// Auto-run analysis for default preset when page loads
document.addEventListener('DOMContentLoaded', () => {
    analyzeIP();
    inspectPort();
});

