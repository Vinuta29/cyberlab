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

// ==========================================================================
// TOPIC 2: DNS RESOLUTION SIMULATOR
// ==========================================================================

// Simulated DNS Database with Zone Records
const DNS_DATABASE = {
    'cyberlab.edu': {
        ip: '192.0.2.45',
        ipv6: '2001:db8:85a3::8a2e:370:7334',
        tld: '.edu',
        rootServer: 'a.root-servers.net (198.41.0.4)',
        tldServer: 'a.edu-servers.net (192.5.6.30)',
        authServer: 'ns1.cyberlab.edu (198.51.100.10)',
        records: [
            { type: 'A', purpose: 'Host IPv4 Address', value: '192.0.2.45', ttl: '3600s (1h)' },
            { type: 'AAAA', purpose: 'Host IPv6 Address', value: '2001:db8:85a3::8a2e:370:7334', ttl: '3600s (1h)' },
            { type: 'CNAME', purpose: 'Canonical Alias (www)', value: 'cyberlab.edu', ttl: '86400s (24h)' },
            { type: 'MX', purpose: 'Mail Server Exchange', value: '10 mail.cyberlab.edu', ttl: '3600s (1h)' },
            { type: 'TXT', purpose: 'SPF Domain Verification', value: '"v=spf1 include:_spf.cyberlab.edu ~all"', ttl: '3600s (1h)' }
        ]
    },
    'google.com': {
        ip: '142.250.190.46',
        ipv6: '2607:f8b0:4005:805::200e',
        tld: '.com',
        rootServer: 'a.root-servers.net (198.41.0.4)',
        tldServer: 'a.gtld-servers.net (192.5.6.30)',
        authServer: 'ns1.google.com (216.239.32.10)',
        records: [
            { type: 'A', purpose: 'Host IPv4 Address', value: '142.250.190.46', ttl: '300s (5m)' },
            { type: 'AAAA', purpose: 'Host IPv6 Address', value: '2607:f8b0:4005:805::200e', ttl: '300s (5m)' },
            { type: 'MX', purpose: 'Mail Server Exchange', value: 'smtp.google.com', ttl: '3600s (1h)' },
            { type: 'TXT', purpose: 'Domain Ownership Check', value: '"google-site-verification=abc123xyz"', ttl: '3600s (1h)' }
        ]
    },
    'wikipedia.org': {
        ip: '208.80.154.224',
        ipv6: '2620:0:861:ed1a::1',
        tld: '.org',
        rootServer: 'a.root-servers.net (198.41.0.4)',
        tldServer: 'a0.org.afilias-nst.info (199.19.56.1)',
        authServer: 'ns0.wikimedia.org (208.80.154.238)',
        records: [
            { type: 'A', purpose: 'Host IPv4 Address', value: '208.80.154.224', ttl: '600s (10m)' },
            { type: 'AAAA', purpose: 'Host IPv6 Address', value: '2620:0:861:ed1a::1', ttl: '600s (10m)' },
            { type: 'MX', purpose: 'Mail Server Exchange', value: '10 mx1001.wikimedia.org', ttl: '3600s (1h)' },
            { type: 'TXT', purpose: 'SPF Policy', value: '"v=spf1 include:wikimedia.org ~all"', ttl: '3600s (1h)' }
        ]
    },
    'bank-secure.com': {
        ip: '198.51.100.88',
        ipv6: '2001:db8:bank::88',
        tld: '.com',
        rootServer: 'a.root-servers.net (198.41.0.4)',
        tldServer: 'a.gtld-servers.net (192.5.6.30)',
        authServer: 'ns1.bank-secure.com (198.51.100.2)',
        records: [
            { type: 'A', purpose: 'Host IPv4 Address', value: '198.51.100.88', ttl: '300s (5m)' },
            { type: 'AAAA', purpose: 'Host IPv6 Address', value: '2001:db8:bank::88', ttl: '300s (5m)' },
            { type: 'MX', purpose: 'High-Priority Mail Gateway', value: '5 mail.bank-secure.com', ttl: '300s (5m)' },
            { type: 'TXT', purpose: 'Strict DMARC Policy', value: '"v=DMARC1; p=reject; sp=reject;"', ttl: '3600s (1h)' }
        ]
    },
    'github.com': {
        ip: '140.82.121.4',
        ipv6: '2606:50c0:8000::154',
        tld: '.com',
        rootServer: 'a.root-servers.net (198.41.0.4)',
        tldServer: 'a.gtld-servers.net (192.5.6.30)',
        authServer: 'dns1.p01.nsone.net (198.51.44.1)',
        records: [
            { type: 'A', purpose: 'Host IPv4 Address', value: '140.82.121.4', ttl: '60s (1m)' },
            { type: 'AAAA', purpose: 'Host IPv6 Address', value: '2606:50c0:8000::154', ttl: '60s (1m)' },
            { type: 'MX', purpose: 'Mail Server Exchange', value: '10 aspmx.l.google.com', ttl: '3600s (1h)' },
            { type: 'TXT', purpose: 'Domain Verification Token', value: '"github-verification=abc789"', ttl: '3600s (1h)' }
        ]
    }
};

let currentDNSStep = 0;
let isAutoResolving = false;

/**
 * Load DNS Domain Preset
 */
function loadDNSPreset(domain) {
    const input = document.getElementById('dns-input');
    if (input) {
        input.value = domain;
        resetDNSQuery();
    }
}

/**
 * Reset DNS Simulator to initial idle state
 */
function resetDNSQuery() {
    currentDNSStep = 0;
    isAutoResolving = false;

    // Reset node card visual classes
    const nodes = document.querySelectorAll('.dns-node-card');
    nodes.forEach(n => {
        n.classList.remove('active-node', 'resolved-node');
    });

    // Reset node status labels
    document.getElementById('status-client').textContent = 'Waiting for URL request...';
    document.getElementById('status-resolver').textContent = 'Idle (Cache ready)';
    document.getElementById('status-root').textContent = 'Manages Root Zone (.)';
    document.getElementById('status-tld').textContent = 'Manages TLD Registry';
    document.getElementById('status-auth').textContent = 'Holds Final Zone File';

    // Reset badge & button
    const badge = document.getElementById('dns-status-badge');
    badge.className = 'card-badge badge-private';
    badge.textContent = 'READY TO QUERY';

    const stepBtn = document.getElementById('btn-dns-step');
    stepBtn.textContent = 'Step Through Query →';
    stepBtn.disabled = false;

    // Clear terminal logs
    const logs = document.getElementById('dns-terminal-logs');
    logs.innerHTML = '<div class="terminal-log-line log-info">System initialized. Click "Step Through Query" or "Resolve Automatically".</div>';

    // Update zone table for current input
    const domain = (document.getElementById('dns-input').value || 'cyberlab.edu').trim().toLowerCase();
    renderDNSZoneTable(domain);
}

/**
 * Append formatted log line to DNS terminal trace
 */
function appendDNSLog(typeClass, prefix, message) {
    const logs = document.getElementById('dns-terminal-logs');
    const time = new Date().toLocaleTimeString();
    const line = document.createElement('div');
    line.className = `terminal-log-line ${typeClass}`;
    line.innerHTML = `<span style="color: var(--text-muted);">[${time}]</span> <strong>[${prefix}]</strong> ${message}`;
    logs.appendChild(line);
    logs.scrollTop = logs.scrollHeight;
}

/**
 * Render Zone File Records in the table
 */
function renderDNSZoneTable(domain) {
    const zoneDomainSpan = document.getElementById('dns-zone-domain');
    const tbody = document.getElementById('dns-records-tbody');
    const info = DNS_DATABASE[domain] || DNS_DATABASE['cyberlab.edu'];

    if (zoneDomainSpan) zoneDomainSpan.textContent = domain;
    if (!tbody) return;

    tbody.innerHTML = info.records.map(r => `
        <tr>
            <td><span class="card-badge badge-private">${r.type}</span></td>
            <td>${r.purpose}</td>
            <td style="color: var(--accent-cyan); font-weight: 600;">${r.value}</td>
            <td>${r.ttl}</td>
        </tr>
    `).join('');

    // Update dynamic node labels for this domain
    const tld = domain.substring(domain.lastIndexOf('.'));
    document.getElementById('role-tld').textContent = `${tld} Registry Server`;
    document.getElementById('name-tld').textContent = `${tld.toUpperCase()} TLD Server`;
    document.getElementById('role-auth').textContent = info.authServer.split(' ')[0];
}

/**
 * Step Through the 5-Stage DNS Recursive Query Hierarchy
 */
function stepDNSQuery() {
    const input = document.getElementById('dns-input');
    const domain = (input.value || 'cyberlab.edu').trim().toLowerCase();
    const info = DNS_DATABASE[domain] || {
        ip: '203.0.113.99',
        ipv6: '2001:db8:custom::1',
        tld: '.' + (domain.split('.').pop() || 'com'),
        rootServer: 'a.root-servers.net (198.41.0.4)',
        tldServer: `a.${domain.split('.').pop() || 'com'}-servers.net`,
        authServer: `ns1.${domain} (203.0.113.10)`,
        records: [
            { type: 'A', purpose: 'Host IPv4 Address', value: '203.0.113.99', ttl: '300s' }
        ]
    };

    renderDNSZoneTable(domain);

    const clientNode = document.getElementById('dns-node-client');
    const resolverNode = document.getElementById('dns-node-resolver');
    const rootNode = document.getElementById('dns-node-root');
    const tldNode = document.getElementById('dns-node-tld');
    const authNode = document.getElementById('dns-node-auth');
    const badge = document.getElementById('dns-status-badge');
    const stepBtn = document.getElementById('btn-dns-step');

    currentDNSStep++;

    // Clear previous active nodes
    document.querySelectorAll('.dns-node-card').forEach(n => n.classList.remove('active-node'));

    switch (currentDNSStep) {
        case 1:
            // STEP 1: Browser -> Local Recursive Resolver
            badge.className = 'card-badge badge-private';
            badge.textContent = 'STEP 1: BROWSER → RESOLVER';
            clientNode.classList.add('active-node');
            resolverNode.classList.add('active-node');

            document.getElementById('status-client').textContent = `Looking up ${domain}...`;
            document.getElementById('status-resolver').textContent = 'Checking local cache (Miss)...';

            appendDNSLog('log-query', 'QUERY', `Client Browser queries Recursive Resolver (8.8.8.8) for <strong>${domain}</strong> [A Record] over UDP 53.`);
            appendDNSLog('log-info', 'CACHE', `Recursive Resolver checks local RAM cache. Cache miss! Beginning iterative resolution...`);
            stepBtn.textContent = 'Step 2: Ask Root Server (.) →';
            break;

        case 2:
            // STEP 2: Recursive Resolver -> Root Server (.)
            badge.className = 'card-badge badge-private';
            badge.textContent = 'STEP 2: RESOLVER → ROOT (.)';
            resolverNode.classList.add('active-node');
            rootNode.classList.add('active-node');

            document.getElementById('status-root').textContent = `Directs to ${info.tld} TLD`;
            document.getElementById('status-resolver').textContent = `Queried Root Server`;

            appendDNSLog('log-query', 'QUERY', `Resolver queries Root Nameserver (a.root-servers.net): "Where is ${domain}?"`);
            appendDNSLog('log-referral', 'REFERRAL', `Root Server replies: "I don't know ${domain}, but here is the referral to the <strong>${info.tld} TLD Nameserver</strong> (${info.tldServer})."`);
            stepBtn.textContent = 'Step 3: Ask TLD Server →';
            break;

        case 3:
            // STEP 3: Recursive Resolver -> TLD Server
            badge.className = 'card-badge badge-private';
            badge.textContent = `STEP 3: RESOLVER → ${info.tld.toUpperCase()} TLD`;
            resolverNode.classList.add('active-node');
            tldNode.classList.add('active-node');

            document.getElementById('status-tld').textContent = `Directs to ${info.authServer.split(' ')[0]}`;
            document.getElementById('status-resolver').textContent = `Queried TLD Server`;

            appendDNSLog('log-query', 'QUERY', `Resolver queries ${info.tld} TLD Server: "Who manages authoritative records for ${domain}?"`);
            appendDNSLog('log-referral', 'REFERRAL', `${info.tld} TLD Server replies: "Referral to Authoritative Nameserver <strong>${info.authServer}</strong>."`);
            stepBtn.textContent = 'Step 4: Query Authoritative Server →';
            break;

        case 4:
            // STEP 4: Recursive Resolver -> Authoritative Server
            badge.className = 'card-badge badge-secure';
            badge.textContent = 'STEP 4: AUTHORITATIVE ANSWER';
            resolverNode.classList.add('active-node');
            authNode.classList.add('active-node');

            document.getElementById('status-auth').textContent = `Returned A Record: ${info.ip}`;
            document.getElementById('status-resolver').textContent = `Got A Record: ${info.ip}`;

            appendDNSLog('log-query', 'QUERY', `Resolver queries Authoritative Server (${info.authServer.split(' ')[0]}): "Give me the definitive A record for ${domain}."`);
            appendDNSLog('log-answer', 'ANSWER', `Authoritative Server answers: <strong>${domain} IN A ${info.ip}</strong> (TTL: 3600 seconds).`);
            stepBtn.textContent = 'Step 5: Deliver to Client →';
            break;

        case 5:
            // STEP 5: Delivery & Caching to Client
            badge.className = 'card-badge badge-public';
            badge.textContent = `RESOLVED: ${info.ip}`;
            clientNode.classList.add('resolved-node');
            resolverNode.classList.add('resolved-node');
            authNode.classList.add('resolved-node');

            document.getElementById('status-client').textContent = `Connected to ${info.ip}`;
            document.getElementById('status-resolver').textContent = `Cached ${domain} -> ${info.ip}`;

            appendDNSLog('log-answer', 'COMPLETE', `Recursive Resolver caches record in RAM and delivers <strong>${info.ip}</strong> to Client.`);
            appendDNSLog('log-info', 'CONNECT', `Client browser can now establish a TCP 3-way handshake to <strong>${info.ip}:443</strong>! Resolution completed.`);

            stepBtn.textContent = '✓ Resolution Finished (Click Reset)';
            stepBtn.disabled = true;
            isAutoResolving = false;
            break;
    }
}

/**
 * Automatically advance through all DNS steps with smooth timing
 */
function autoResolveDNS() {
    if (currentDNSStep >= 5) {
        resetDNSQuery();
    }
    isAutoResolving = true;

    function nextStep() {
        if (!isAutoResolving || currentDNSStep >= 5) return;
        stepDNSQuery();
        if (currentDNSStep < 5) {
            setTimeout(nextStep, 1100);
        }
    }

    nextStep();
}

// ==========================================================================
// TOPIC 3: HTTP REQUEST & RESPONSE INSPECTOR
// ==========================================================================

// Method metadata
const HTTP_METHODS = {
    GET:    { safe: true,  idempotent: true,  body: false, desc: 'Retrieves a resource. Safe and idempotent — repeated calls produce no side effects on the server. No request body.' },
    POST:   { safe: false, idempotent: false, body: true,  desc: 'Submits data to create a new resource. Not idempotent — sending the same POST twice creates two records.' },
    PUT:    { safe: false, idempotent: true,  body: true,  desc: 'Replaces an existing resource entirely. Idempotent — the second identical PUT has no additional effect.' },
    DELETE: { safe: false, idempotent: true,  body: false, desc: 'Removes a resource. Idempotent — deleting the same resource twice results in the same final state (gone).' },
    HEAD:   { safe: true,  idempotent: true,  body: false, desc: 'Identical to GET but the server returns headers only, with no response body. Used to check if a resource exists or its size.' }
};

// Status code definitions
const HTTP_STATUS_CODES = {
    200: { text: 'OK',                   cls: 'http-status-200', cat: '2xx SUCCESS',   body: '{\n  "moduleId": "networking",\n  "completed": false,\n  "attemptsCount": 2,\n  "bestScore": 4\n}', desc: 'The request was fully successful. The response body contains the requested data.' },
    201: { text: 'Created',              cls: 'http-status-200', cat: '2xx SUCCESS',   body: '{\n  "moduleId": "networking",\n  "score": 4,\n  "totalQuestions": 4,\n  "percentage": 100\n}', desc: 'A new resource was created as a result of the request (e.g. a quiz attempt row inserted in the database). Used with POST.' },
    301: { text: 'Moved Permanently',   cls: 'http-status-3xx', cat: '3xx REDIRECT',  body: '', desc: 'The resource has permanently moved to a new URL. Browsers and search engines should update their bookmarks. The Location header gives the new URL.' },
    400: { text: 'Bad Request',         cls: 'http-status-4xx', cat: '4xx CLIENT ERROR', body: '{\n  "error": "Invalid submission: answers must be an array"\n}', desc: 'The server could not parse the request because the client sent malformed or invalid data. Fix the request before retrying.' },
    401: { text: 'Unauthorized',        cls: 'http-status-4xx', cat: '4xx CLIENT ERROR', body: '{\n  "error": "Authentication required"\n}', desc: 'The client must authenticate first (login) before the server will process the request.' },
    403: { text: 'Forbidden',           cls: 'http-status-4xx', cat: '4xx CLIENT ERROR', body: '{\n  "error": "You do not have permission to access this resource"\n}', desc: 'The server recognized the client but refuses access. Authentication would not help — the user is logged in but lacks permission.' },
    404: { text: 'Not Found',           cls: 'http-status-4xx', cat: '4xx CLIENT ERROR', body: '{\n  "error": "Invalid module ID"\n}', desc: 'The requested resource does not exist on this server. Check the URL for typos.' },
    500: { text: 'Internal Server Error', cls: 'http-status-5xx', cat: '5xx SERVER ERROR', body: '{\n  "error": "Internal server error"\n}', desc: 'An unexpected condition occurred on the server. This is a backend bug — the client request was likely fine.' }
};

let currentHTTPMethod = 'GET';

function setHTTPMethod(method) {
    currentHTTPMethod = method;
    buildHTTPRequest();
}

function buildHTTPRequest() {
    const path = document.getElementById('http-url-input').value.trim() || '/api/health';
    const info = HTTP_METHODS[currentHTTPMethod] || HTTP_METHODS.GET;
    const badge = document.getElementById('http-method-badge');
    const startLine = document.getElementById('req-start-line');
    const headersBlock = document.getElementById('req-headers-block');
    const bodySection = document.getElementById('req-body-section');
    const bodyBlock = document.getElementById('req-body-block');
    const explanation = document.getElementById('http-method-explanation');

    // Badge
    const isSafe = info.safe;
    badge.className = `card-badge ${isSafe ? 'badge-secure' : 'badge-insecure'}`;
    badge.textContent = `${currentHTTPMethod} — ${isSafe ? 'SAFE' : 'MODIFYING'}`;

    // Start line
    startLine.innerHTML = `<span class="http-method-text">${currentHTTPMethod}</span> ${path} <span class="http-version">HTTP/1.1</span>`;

    // Headers
    const headers = [
        { k: 'Host',            v: 'localhost:3000' },
        { k: 'User-Agent',      v: 'Mozilla/5.0 (CYBERLAB Browser 1.0)' },
        { k: 'Accept',          v: 'application/json' },
        { k: 'Accept-Language', v: 'en-US,en;q=0.9' },
        { k: 'Connection',      v: 'keep-alive' }
    ];

    if (info.body) {
        headers.push({ k: 'Content-Type',   v: 'application/json' });
        headers.push({ k: 'Content-Length', v: '47' });
    }

    headersBlock.innerHTML = headers.map(h =>
        `<div class="packet-header-line"><span class="hk">${h.k}:</span> <span class="hv">${h.v}</span></div>`
    ).join('');

    // Body
    if (info.body) {
        bodySection.style.display = 'block';
        bodyBlock.textContent = '{\n  "answers": [\n    { "questionId": "net-q1", "selectedIndex": 1 }\n  ]\n}';
    } else {
        bodySection.style.display = 'none';
    }

    // Explanation
    explanation.innerHTML = `
        <strong>HTTP ${currentHTTPMethod}:</strong> ${info.desc}
        <br><strong>Safe:</strong> ${info.safe ? 'Yes (read-only, no server state change)' : 'No (modifies server state)'}
        &nbsp;&nbsp;<strong>Idempotent:</strong> ${info.idempotent ? 'Yes (repeating is harmless)' : 'No (repeating creates duplicates)'}
    `;

    // Also refresh response to match current path context
    showHTTPStatus(200);
}

function showHTTPStatus(code) {
    const info = HTTP_STATUS_CODES[code];
    if (!info) return;

    const badge = document.getElementById('http-status-badge');
    const statusLine = document.getElementById('res-status-line');
    const headersBlock = document.getElementById('res-headers-block');
    const bodyBlock = document.getElementById('res-body-block');
    const explanation = document.getElementById('http-status-explanation');

    // Badge
    badge.className = `card-badge ${code < 300 ? 'badge-secure' : code < 400 ? 'badge-loopback' : 'badge-invalid'}`;
    badge.textContent = info.cat;

    // Status line
    statusLine.innerHTML = `<span class="http-version">HTTP/1.1</span> <span class="${info.cls}">${code} ${info.text}</span>`;

    // Response headers
    const now = new Date().toUTCString();
    const resHeaders = [
        { k: 'Date',           v: now },
        { k: 'Content-Type',   v: 'application/json; charset=utf-8' },
        { k: 'Content-Length', v: info.body ? String(info.body.length) : '0' },
        { k: 'X-Powered-By',   v: 'Express (CYBERLAB Backend)' },
        { k: 'Connection',     v: 'keep-alive' }
    ];
    if (code === 301) {
        resHeaders.push({ k: 'Location', v: 'https://localhost:3000/api/progress/networking' });
    }

    headersBlock.innerHTML = resHeaders.map(h =>
        `<div class="packet-header-line"><span class="hk">${h.k}:</span> <span class="hv">${h.v}</span></div>`
    ).join('');

    // Response body
    bodyBlock.textContent = info.body || '(Empty response body)';

    // Explanation
    explanation.innerHTML = `<strong>HTTP ${code} ${info.text}:</strong> ${info.desc}`;
}

// ==========================================================================
// TOPIC 4: TCP THREE-WAY HANDSHAKE SIMULATOR
// ==========================================================================

const TCP_PRESETS = {
    web: {
        clientSocket: '192.168.1.100:54321',
        serverSocket: '93.184.216.34:443',
        serverName: 'Web Server (HTTPS)',
        seqC: 1000,
        seqS: 4000
    },
    ssh: {
        clientSocket: '192.168.1.100:52849',
        serverSocket: '10.0.0.5:22',
        serverName: 'SSH Server',
        seqC: 2500,
        seqS: 8800
    },
    api: {
        clientSocket: '127.0.0.1:50123',
        serverSocket: '127.0.0.1:3000',
        serverName: 'CYBERLAB API Server',
        seqC: 500,
        seqS: 1200
    }
};

let tcpStep = 0;
let tcpPreset = TCP_PRESETS.web;
let tcpAutoTimer = null;

function loadTCPPreset(key) {
    tcpPreset = TCP_PRESETS[key] || TCP_PRESETS.web;
    document.getElementById('tcp-client-ip').textContent = tcpPreset.clientSocket;
    document.getElementById('tcp-server-ip').textContent = tcpPreset.serverSocket;
    document.getElementById('tcp-server-name').textContent = tcpPreset.serverName;
    resetTCPHandshake();
}

function resetTCPHandshake() {
    tcpStep = 0;
    if (tcpAutoTimer) clearTimeout(tcpAutoTimer);

    // Reset host boxes
    document.getElementById('tcp-client-box').className = 'tcp-host-box';
    document.getElementById('tcp-server-box').className = 'tcp-host-box';

    // Reset state pills
    const clientPill = document.getElementById('tcp-client-state');
    const serverPill = document.getElementById('tcp-server-state');
    clientPill.className = 'tcp-state-pill';
    clientPill.textContent = 'CLOSED';
    serverPill.className = 'tcp-state-pill';
    serverPill.textContent = 'LISTEN';

    // Reset step nodes
    ['tcp-step-1','tcp-step-2','tcp-step-3'].forEach(id => {
        document.getElementById(id).className = 'tcp-step-node';
    });
    ['tcp-conn-1','tcp-conn-2'].forEach(id => {
        document.getElementById(id).className = 'tcp-step-connector';
    });

    // Reset packet bubbles
    ['tcp-pkt-1','tcp-pkt-2','tcp-pkt-3'].forEach(id => {
        const el = document.getElementById(id);
        el.style.display = 'none';
        el.className = 'tcp-packet-bubble';
    });

    // Reset badge and button
    const badge = document.getElementById('tcp-state-badge');
    badge.className = 'card-badge badge-private';
    badge.textContent = 'CLOSED';

    const btn = document.getElementById('btn-tcp-step');
    btn.textContent = 'Start Handshake (SYN) →';
    btn.disabled = false;

    // Reset breakdown
    document.getElementById('tcp-breakdown-content').innerHTML =
        '<span style="color: var(--text-muted);">Click "Start Handshake" to inspect the first TCP segment.</span>';

    // Clear log
    document.getElementById('tcp-log').innerHTML = '';

    // Reset IPs from preset
    document.getElementById('tcp-client-ip').textContent = tcpPreset.clientSocket;
    document.getElementById('tcp-server-ip').textContent = tcpPreset.serverSocket;
    document.getElementById('tcp-server-name').textContent = tcpPreset.serverName;
}

function appendTCPLog(text, cls = 'log-info') {
    const log = document.getElementById('tcp-log');
    const t = new Date().toLocaleTimeString();
    const line = document.createElement('div');
    line.className = `terminal-log-line ${cls}`;
    line.innerHTML = `<span style="color:var(--text-muted);">[${t}]</span> ${text}`;
    log.appendChild(line);
    log.scrollTop = log.scrollHeight;
}

function animateTCPPacket(bubbleId, cssClass, label, fromRight = false) {
    const bubble = document.getElementById(bubbleId);
    bubble.className = `tcp-packet-bubble ${cssClass}`;
    bubble.textContent = label;
    bubble.style.display = 'block';
    bubble.style.left = fromRight ? '85%' : '5%';
    setTimeout(() => {
        bubble.style.left = fromRight ? '5%' : '85%';
    }, 50);
}

function stepTCPHandshake() {
    tcpStep++;
    const badge = document.getElementById('tcp-state-badge');
    const clientPill = document.getElementById('tcp-client-state');
    const serverPill = document.getElementById('tcp-server-state');
    const btn = document.getElementById('btn-tcp-step');
    const clientBox = document.getElementById('tcp-client-box');
    const serverBox = document.getElementById('tcp-server-box');
    const breakdown = document.getElementById('tcp-breakdown-content');
    const { seqC, seqS } = tcpPreset;

    if (tcpStep === 1) {
        // ---- SYN ----
        clientBox.classList.add('tcp-active');
        clientPill.className = 'tcp-state-pill state-syn';
        clientPill.textContent = 'SYN_SENT';

        document.getElementById('tcp-step-1').className = 'tcp-step-node step-active';
        badge.className = 'card-badge badge-loopback';
        badge.textContent = 'SYN SENT';

        animateTCPPacket('tcp-pkt-1', 'tcp-bubble-syn', 'SYN');

        breakdown.innerHTML = `
            <div class="breakdown-row"><span class="breakdown-field">SYN</span><span class="breakdown-eq">=</span><span class="breakdown-val">1</span><span class="breakdown-note">(Synchronize flag set — requesting connection)</span></div>
            <div class="breakdown-row"><span class="breakdown-field">SEQ</span><span class="breakdown-eq">=</span><span class="breakdown-val">${seqC}</span><span class="breakdown-note">(Client's randomly chosen Initial Sequence Number)</span></div>
            <div class="breakdown-row"><span class="breakdown-field">ACK</span><span class="breakdown-eq">=</span><span class="breakdown-val">0</span><span class="breakdown-note">(No acknowledgement yet — first packet)</span></div>
            <div class="breakdown-row"><span class="breakdown-field">SOURCE</span><span class="breakdown-eq">=</span><span class="breakdown-val">${tcpPreset.clientSocket}</span></div>
            <div class="breakdown-row"><span class="breakdown-field">DEST</span><span class="breakdown-eq">=</span><span class="breakdown-val">${tcpPreset.serverSocket}</span></div>
        `;

        appendTCPLog(`<strong>[CLIENT → SERVER]</strong> SYN segment sent. Seq=${seqC}. "Hello Server, I want to connect!"`, 'log-query');
        btn.textContent = 'Step 2: Server Replies (SYN-ACK) →';

    } else if (tcpStep === 2) {
        // ---- SYN-ACK ----
        serverBox.classList.add('tcp-active');
        serverPill.className = 'tcp-state-pill state-syn';
        serverPill.textContent = 'SYN_RCVD';

        document.getElementById('tcp-step-2').className = 'tcp-step-node step-active';
        document.getElementById('tcp-step-1').className = 'tcp-step-node step-done';
        document.getElementById('tcp-conn-1').className = 'tcp-step-connector conn-done';
        badge.className = 'card-badge badge-private';
        badge.textContent = 'SYN-ACK SENT';

        animateTCPPacket('tcp-pkt-2', 'tcp-bubble-synack', 'SYN-ACK', true);

        breakdown.innerHTML = `
            <div class="breakdown-row"><span class="breakdown-field">SYN</span><span class="breakdown-eq">=</span><span class="breakdown-val">1</span><span class="breakdown-note">(Server also sets its own SYN to agree)</span></div>
            <div class="breakdown-row"><span class="breakdown-field">ACK</span><span class="breakdown-eq">=</span><span class="breakdown-val">1</span><span class="breakdown-note">(Server acknowledges the client's SYN)</span></div>
            <div class="breakdown-row"><span class="breakdown-field">SEQ</span><span class="breakdown-eq">=</span><span class="breakdown-val">${seqS}</span><span class="breakdown-note">(Server's own randomly chosen ISN)</span></div>
            <div class="breakdown-row"><span class="breakdown-field">ACK_NUM</span><span class="breakdown-eq">=</span><span class="breakdown-val">${seqC + 1}</span><span class="breakdown-note">(Client's SEQ + 1 means: "I received up to byte ${seqC}, send ${seqC + 1} next")</span></div>
            <div class="breakdown-row"><span class="breakdown-field">SOURCE</span><span class="breakdown-eq">=</span><span class="breakdown-val">${tcpPreset.serverSocket}</span></div>
        `;

        appendTCPLog(`<strong>[SERVER → CLIENT]</strong> SYN-ACK sent. Seq=${seqS}, Ack=${seqC + 1}. "Hello Client! I'm ready. Got your SYN."`, 'log-referral');
        btn.textContent = 'Step 3: Client Confirms (ACK) →';

    } else if (tcpStep === 3) {
        // ---- ACK ----
        clientBox.classList.remove('tcp-active');
        clientBox.classList.add('tcp-established');
        serverBox.classList.remove('tcp-active');
        serverBox.classList.add('tcp-established');

        clientPill.className = 'tcp-state-pill state-established';
        clientPill.textContent = 'ESTABLISHED';
        serverPill.className = 'tcp-state-pill state-established';
        serverPill.textContent = 'ESTABLISHED';

        document.getElementById('tcp-step-3').className = 'tcp-step-node step-active';
        document.getElementById('tcp-step-2').className = 'tcp-step-node step-done';
        document.getElementById('tcp-conn-2').className = 'tcp-step-connector conn-done';
        badge.className = 'card-badge badge-secure';
        badge.textContent = 'ESTABLISHED ✓';

        animateTCPPacket('tcp-pkt-3', 'tcp-bubble-ack', 'ACK');

        breakdown.innerHTML = `
            <div class="breakdown-row"><span class="breakdown-field">SYN</span><span class="breakdown-eq">=</span><span class="breakdown-val">0</span><span class="breakdown-note">(No new SYN — connection already agreed)</span></div>
            <div class="breakdown-row"><span class="breakdown-field">ACK</span><span class="breakdown-eq">=</span><span class="breakdown-val">1</span><span class="breakdown-note">(Acknowledging the Server's SYN-ACK)</span></div>
            <div class="breakdown-row"><span class="breakdown-field">SEQ</span><span class="breakdown-eq">=</span><span class="breakdown-val">${seqC + 1}</span><span class="breakdown-note">(Incremented — client ready to send data from here)</span></div>
            <div class="breakdown-row"><span class="breakdown-field">ACK_NUM</span><span class="breakdown-eq">=</span><span class="breakdown-val">${seqS + 1}</span><span class="breakdown-note">("I received up to byte ${seqS} from server, send ${seqS + 1} next")</span></div>
            <div class="breakdown-row" style="margin-top: 0.5rem;"><span class="breakdown-val" style="font-size: 0.95rem;">✓ Connection ESTABLISHED — both hosts ready to exchange application data!</span></div>
        `;

        appendTCPLog(`<strong>[CLIENT → SERVER]</strong> Final ACK sent. Ack=${seqS + 1}.`, 'log-answer');
        appendTCPLog(`<strong>[ESTABLISHED]</strong> Full-duplex TCP connection active. HTTP/HTTPS data can now flow.`, 'log-answer');

        document.getElementById('tcp-step-3').className = 'tcp-step-node step-done';
        btn.textContent = '✓ Handshake Complete (Click Reset)';
        btn.disabled = true;
    }
}

function autoTCPHandshake() {
    resetTCPHandshake();
    function next() {
        if (tcpStep >= 3) return;
        stepTCPHandshake();
        if (tcpStep < 3) {
            tcpAutoTimer = setTimeout(next, 1000);
        }
    }
    setTimeout(next, 300);
}

// ==========================================================================
// TOPIC 5: TCP vs UDP PACKET LOSS SIMULATOR
// ==========================================================================

function simulateTCPLoss() {
    const track = document.getElementById('tcp-loss-track');
    const result = document.getElementById('tcp-loss-result');
    track.innerHTML = '';
    result.textContent = 'Transmitting...';

    const droppedPackets = new Set([3, 6, 8]); // packets that "get lost"
    let i = 1;

    const addPacket = () => {
        if (i > 10) {
            // TCP retransmits the dropped ones
            setTimeout(() => {
                droppedPackets.forEach(n => {
                    const retx = document.createElement('div');
                    retx.className = 'loss-pkt pkt-retx';
                    retx.textContent = `${n}R`;
                    retx.title = `Packet ${n} retransmitted by TCP`;
                    track.appendChild(retx);
                });
                result.textContent = `✓ All 10 packets delivered (${droppedPackets.size} required retransmission). TCP guarantees reliability.`;
            }, 400);
            return;
        }

        const pkt = document.createElement('div');
        pkt.className = `loss-pkt ${droppedPackets.has(i) ? 'pkt-lost' : 'pkt-ok'}`;
        pkt.textContent = droppedPackets.has(i) ? `✕` : `${i}`;
        pkt.title = droppedPackets.has(i) ? `Packet ${i} dropped by router` : `Packet ${i} delivered`;
        track.appendChild(pkt);
        i++;
        setTimeout(addPacket, 150);
    };

    addPacket();
}

function simulateUDPLoss() {
    const track = document.getElementById('udp-loss-track');
    const result = document.getElementById('udp-result');
    track.innerHTML = '';
    result.textContent = 'Transmitting...';

    const droppedPackets = new Set([3, 6, 8]);
    let i = 1;

    const addPacket = () => {
        if (i > 10) {
            result.textContent = `⚠ ${10 - droppedPackets.size}/10 packets received. Packets ${[...droppedPackets].join(', ')} lost and gone forever — UDP does NOT retransmit.`;
            return;
        }

        const pkt = document.createElement('div');
        pkt.className = `loss-pkt ${droppedPackets.has(i) ? 'pkt-lost' : 'pkt-ok'}`;
        pkt.textContent = droppedPackets.has(i) ? `✕` : `${i}`;
        pkt.title = droppedPackets.has(i) ? `Packet ${i} dropped — lost forever` : `Packet ${i} delivered`;
        track.appendChild(pkt);
        i++;
        setTimeout(addPacket, 150);
    };

    addPacket();
}

// Auto-run analysis for default preset when page loads
document.addEventListener('DOMContentLoaded', () => {
    analyzeIP();
    inspectPort();
    renderDNSZoneTable('cyberlab.edu');
    buildHTTPRequest();
    showHTTPStatus(200);
    loadTCPPreset('web');
});


