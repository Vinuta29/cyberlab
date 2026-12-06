/**
 * ==============================================================================
 * CYBERLAB -- Web Security Playground
 * Module: Web Security (Member 3)
 * File: frontend/js/web-security.js
 *
 * Demonstrates:
 * 1. SQL Injection (SQLi) educational simulation (Vulnerable vs Parameterized).
 * 2. Cross-Site Scripting (XSS) educational simulation (Unsafe innerHTML vs safe textContent).
 *
 * SAFETY GUARANTEES:
 * - NO real vulnerable SQL queries are executed.
 * - String concatenation and query alterations are simulated with mock data.
 * - NO untrusted or user-supplied strings are ever passed into innerHTML.
 * - The live XSS preview strictly uses .textContent to guarantee safe rendering.
 * ==============================================================================
 */

(function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // 1. Mock Database Records (Educational dataset for SQLi simulation)
  // ---------------------------------------------------------------------------
  const MOCK_USERS = [
    { id: 1, username: 'admin', role: 'Administrator', email: 'admin@cyberlab.local' },
    { id: 2, username: 'alice', role: 'Security Analyst', email: 'alice@cyberlab.local' },
    { id: 3, username: 'bob', role: 'Junior Developer', email: 'bob@cyberlab.local' },
    { id: 4, username: 'charlie', role: 'Student Intern', email: 'charlie@cyberlab.local' }
  ];

  // ---------------------------------------------------------------------------
  // 2. Preset Inputs for Guided Learning
  // ---------------------------------------------------------------------------
  const SQLI_PRESETS = [
    { label: "Normal: alice", value: "alice", type: "normal" },
    { label: "Normal: bob", value: "bob", type: "normal" },
    { label: "Attack: ' OR '1'='1", value: "' OR '1'='1", type: "danger" },
    { label: "Attack: admin' --", value: "admin' --", type: "danger" },
    { label: "Attack: ' OR 1=1 #", value: "' OR 1=1 #", type: "danger" }
  ];

  const XSS_PRESETS = [
    { label: "Safe: Hello CyberLab", value: "Welcome to CyberLab!", type: "normal" },
    { label: "Safe: Student Name", value: "Alex Johnson", type: "normal" },
    { label: "Attack: <script> Tag", value: "<script>alert('XSS Exploit!')</script>", type: "danger" },
    { label: "Attack: Image Event", value: "<img src=x onerror=alert('Cookie stolen!')>", type: "danger" },
    { label: "Attack: Mouseover Event", value: "<b onmouseover=alert(1)>Hover me!</b>", type: "danger" }
  ];

  // ---------------------------------------------------------------------------
  // 2B. Phase 2 Static Data: Security Header Inspector (Local Samples Only)
  // ---------------------------------------------------------------------------
  const HEADER_DEFINITIONS = [
    {
      name: 'Content-Security-Policy',
      purpose: 'Restricts which origins can load scripts, styles, images, and frames in the browser.',
      risk: 'Without a strong CSP, any XSS flaw can load external malicious scripts or execute inline JavaScript.'
    },
    {
      name: 'Strict-Transport-Security',
      purpose: 'Forces browsers to connect strictly over HTTPS for a specified duration (HSTS).',
      risk: 'Missing or short HSTS leaves users vulnerable to SSL stripping and plaintext HTTP downgrade attacks.'
    },
    {
      name: 'X-Frame-Options',
      purpose: 'Controls whether the page may be embedded inside an <iframe>, <frame>, or <object>.',
      risk: 'Missing framing restrictions allow attackers to overlay invisible frames (Clickjacking).'
    },
    {
      name: 'X-Content-Type-Options',
      purpose: 'Prevents browsers from MIME-sniffing a response away from the declared Content-Type.',
      risk: 'Browsers may interpret uploaded text or image files as executable JavaScript or HTML.'
    },
    {
      name: 'Referrer-Policy',
      purpose: 'Controls how much URL path/query information is sent in the Referer header on outgoing links.',
      risk: 'Full URLs containing session tokens, reset links, or private paths may leak to third-party sites.'
    },
    {
      name: 'Permissions-Policy',
      purpose: 'Explicitly enables or disables sensitive browser APIs such as camera, microphone, and geolocation.',
      risk: 'Embedded third-party scripts or frames could request access to device sensors unnecessarily.'
    }
  ];

  const HEADER_PROFILES = {
    legacy: {
      id: 'legacy',
      label: 'Insecure Legacy Server',
      gradeLabel: 'Grade F | High Risk',
      gradeClass: 'ws-grade-poor',
      summary: 'No defensive HTTP security headers are configured. The browser relies on permissive defaults, leaving users exposed to XSS escalation, clickjacking, MIME sniffing, and downgrade attacks.',
      statusLine: 'HTTP/1.1 200 OK',
      headers: {
        'Content-Security-Policy': { status: 'missing', value: null, note: 'Not sent by server.' },
        'Strict-Transport-Security': { status: 'missing', value: null, note: 'Not sent by server.' },
        'X-Frame-Options': { status: 'missing', value: null, note: 'Not sent by server.' },
        'X-Content-Type-Options': { status: 'missing', value: null, note: 'Not sent by server.' },
        'Referrer-Policy': { status: 'missing', value: null, note: 'Not sent by server.' },
        'Permissions-Policy': { status: 'missing', value: null, note: 'Not sent by server.' }
      }
    },
    partial: {
      id: 'partial',
      label: 'Partially Configured Application',
      gradeLabel: 'Grade C | Moderate Risk',
      gradeClass: 'ws-grade-partial',
      summary: 'Basic framing and MIME-sniffing protections exist, but CSP allows unsafe inline scripts/wildcards, HSTS duration is too short, and privacy/device headers are missing.',
      statusLine: 'HTTP/1.1 200 OK',
      headers: {
        'Content-Security-Policy': {
          status: 'weak',
          value: "default-src 'self' 'unsafe-inline' *;",
          note: "Weak: 'unsafe-inline' and '*' wildcard neutralize most XSS protections."
        },
        'Strict-Transport-Security': {
          status: 'weak',
          value: 'max-age=300',
          note: 'Weak: 5-minute max-age is too short and omits includeSubDomains.'
        },
        'X-Frame-Options': {
          status: 'present',
          value: 'SAMEORIGIN',
          note: 'Present: Only same-origin pages can frame this site.'
        },
        'X-Content-Type-Options': {
          status: 'present',
          value: 'nosniff',
          note: 'Present: Disables MIME-type sniffing.'
        },
        'Referrer-Policy': { status: 'missing', value: null, note: 'Not sent by server.' },
        'Permissions-Policy': { status: 'missing', value: null, note: 'Not sent by server.' }
      }
    },
    hardened: {
      id: 'hardened',
      label: 'Hardened Production Server',
      gradeLabel: 'Grade A+ | Strong Posture',
      gradeClass: 'ws-grade-strong',
      summary: 'All six core browser security headers are properly configured with strict, least-privilege policies that provide defense-in-depth.',
      statusLine: 'HTTP/2 200 OK',
      headers: {
        'Content-Security-Policy': {
          status: 'present',
          value: "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
          note: 'Strong: Blocks inline scripts, external untrusted scripts, plugins, and framing.'
        },
        'Strict-Transport-Security': {
          status: 'present',
          value: 'max-age=31536000; includeSubDomains',
          note: 'Strong: Enforces HTTPS across the domain and subdomains for 1 year.'
        },
        'X-Frame-Options': {
          status: 'present',
          value: 'DENY',
          note: 'Strong: Completely blocks embedding in frames.'
        },
        'X-Content-Type-Options': {
          status: 'present',
          value: 'nosniff',
          note: 'Strong: Enforces declared MIME types.'
        },
        'Referrer-Policy': {
          status: 'present',
          value: 'strict-origin-when-cross-origin',
          note: 'Strong: Sends only origin on cross-origin requests.'
        },
        'Permissions-Policy': {
          status: 'present',
          value: 'geolocation=(), camera=(), microphone=()',
          note: 'Strong: Disables sensitive device APIs by default.'
        }
      }
    }
  };

  // ---------------------------------------------------------------------------
  // 2C. Phase 2 Static Data: Guided Login Investigation (Isolated Mock Data)
  // ---------------------------------------------------------------------------
  const MOCK_LOGIN_ACCOUNTS = [
    {
      username: 'alex.chen',
      role: 'Student',
      demoPassword: 'demo-pass-101',
      illustrativeSalt: 'example-salt-a1',
      illustrativeHashExample: '[Fictional Example] Argon2id(demoPassword, example-salt-a1)'
    },
    {
      username: 'priya.nair',
      role: 'Lab Moderator',
      demoPassword: 'demo-pass-202',
      illustrativeSalt: 'example-salt-b2',
      illustrativeHashExample: '[Fictional Example] Argon2id(demoPassword, example-salt-b2)'
    }
  ];

  const LOGIN_SCENARIOS = {
    normal: {
      label: '1. Normal Login',
      username: 'alex.chen',
      password: 'demo-pass-101',
      mode: 'normal',
      summary: 'Valid mock credentials are checked against the user record and verified safely.'
    },
    sqli: {
      label: '2. SQLi Auth Bypass',
      username: "' OR '1'='1",
      password: 'wrong-password',
      mode: 'sqli',
      summary: 'An injection payload in the username field alters a string-concatenated login query to bypass password verification.'
    },
    enumeration: {
      label: '3. Username Enumeration',
      username: 'unknown.student',
      password: 'demo-pass-101',
      mode: 'enumeration',
      summary: 'Detailed error messages reveal whether a username exists, letting attackers build a list of valid accounts.'
    },
    storage: {
      label: '4. Plaintext vs. Salted Hash',
      username: 'priya.nair',
      password: 'demo-pass-202',
      mode: 'storage',
      summary: 'Compares what happens if a mock user table is leaked when passwords are stored in plaintext versus per-user salted hashes.'
    }
  };

  const LOGIN_CHECK_QUESTIONS = [
    {
      id: 'lc-1',
      question: 'Why should a login endpoint return a generic message like "Invalid username or password"?',
      options: [
        'It makes the database query run faster',
        'It prevents attackers from confirming which usernames exist (username enumeration)',
        'It automatically hashes the user password in the browser'
      ],
      correctIndex: 1,
      explanation: 'Generic login errors stop attackers from probing valid emails or usernames before launching credential-stuffing attacks.'
    },
    {
      id: 'lc-2',
      question: 'Why do modern authentication systems add a unique random salt before hashing each password?',
      options: [
        'So two users with the same password get different hashes, defeating precomputed rainbow tables',
        'So the server can decrypt the password back to plaintext later',
        'So SQL injection payloads are removed from the input'
      ],
      correctIndex: 0,
      explanation: 'Per-user random salts ensure identical passwords produce completely different hashes and block rainbow-table lookups.'
    }
  ];

  // ---------------------------------------------------------------------------
  // 3. Helper: Pure Text HTML Entity Escaping (Educational reference)
  // ---------------------------------------------------------------------------
  /**
   * Safely converts dangerous characters to their corresponding HTML entities.
   * This illustrates how sanitization works before rendering data on a page.
   * @param {string} text - Raw string
   * @returns {string} Encoded string
   */
  function escapeHtml(text) {
    if (typeof text !== 'string') return '';
    return text
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#x27;');
  }

  /**
   * Detects common educational SQL Injection payload patterns for simulation.
   * Never executes SQL; used solely to drive mock demonstration branches.
   * @param {string} value - Raw simulated input
   * @returns {boolean}
   */
  function isSimulatedSqliPayload(value) {
    if (typeof value !== 'string') return false;
    const trimmed = value.trim();
    if (!trimmed) return false;

    const orBooleanPattern = /['"]\s*or\s+(?:['"][^'"]*['"]\s*=\s*['"][^'"]*['"]?|\d+\s*=\s*\d+\b|true\b)/i;
    const commentBypassPattern = /['"]\s*(?:;\s*)?(?:--|#|\/\*)/;
    const unionPattern = /['"]\s*union\s+(?:all\s+)?select\b|['"]\s*union\b/i;

    return orBooleanPattern.test(trimmed) || commentBypassPattern.test(trimmed) || unionPattern.test(trimmed);
  }

  /**
   * Safely populates a status banner using DOM nodes and textContent only.
   * @param {HTMLElement} bannerEl
   * @param {string} bannerClass
   * @param {string} iconText
   * @param {string} titleText
   * @param {string|Array<string|{code: string}>} bodyContent
   */
  function setBannerContent(bannerEl, bannerClass, iconText, titleText, bodyContent) {
    bannerEl.className = `ws-status-banner ${bannerClass}`;
    bannerEl.replaceChildren();

    const iconSpan = document.createElement('span');
    iconSpan.setAttribute('aria-hidden', 'true');
    iconSpan.textContent = iconText;

    const contentDiv = document.createElement('div');
    const strong = document.createElement('strong');
    strong.textContent = titleText;

    const p = document.createElement('p');
    p.className = 'ws-status-body';

    if (Array.isArray(bodyContent)) {
      bodyContent.forEach(part => {
        if (typeof part === 'string') {
          p.appendChild(document.createTextNode(part));
        } else if (part && typeof part.code === 'string') {
          const codeEl = document.createElement('code');
          codeEl.textContent = part.code;
          p.appendChild(codeEl);
        }
      });
    } else {
      p.textContent = String(bodyContent || '');
    }

    contentDiv.appendChild(strong);
    contentDiv.appendChild(p);
    bannerEl.appendChild(iconSpan);
    bannerEl.appendChild(contentDiv);
  }

  // ---------------------------------------------------------------------------
  // 4. Main Initialization Function (Entry point for CYBERLAB)
  // ---------------------------------------------------------------------------
  /**
   * Initializes the Web Security Playground in the designated DOM container.
   * Can be called multiple times safely without creating duplicate markup or listeners.
   * @param {string} containerId - The ID of the container element (default: 'web-security-container')
   */
  function initWebSecurity(containerId = 'web-security-container') {
    const container = document.getElementById(containerId);

    // Guard: Validate container existence
    if (!container) {
      console.error(
        `[CYBERLAB - Web Security] Initialization failed: Element with id "${containerId}" was not found in the DOM.`
      );
      return;
    }

    // Guard: Prevent duplicate initialization
    if (container.dataset.wsInitialized === 'true') {
      console.info('[CYBERLAB - Web Security] Module is already initialized. Skipping redundant setup.');
      return;
    }

    // Mark as initialized
    container.dataset.wsInitialized = 'true';

    // Build the static UI shell
    renderModuleStructure(container);

    // Initialize event listeners and interactive logic
    setupTabNavigation(container);
    setupSqlInjectionDemo(container);
    setupXssDemo(container);
    setupHeaderInspectorDemo(container);
    setupLoginInvestigationDemo(container);

    console.info('[CYBERLAB - Web Security] Playground successfully loaded and ready.');
  }

  // ---------------------------------------------------------------------------
  // 5. DOM Structure Builder
  // ---------------------------------------------------------------------------
  /**
   * Injects the static HTML layout for the playground.
   * Note: All strings used here are hardcoded static application templates.
   * User inputs are never processed here.
   */
  function renderModuleStructure(container) {
    container.innerHTML = `
      <!-- Playground Header -->
      <header class="ws-header">
        <div class="ws-title-row">
          <h1 class="ws-main-title">
            Web Security Playground
          </h1>
          <span class="ws-badge ws-badge-simulated">Interactive Simulation</span>
        </div>
        <p class="ws-subtitle">
          Explore four core web application security topics:
          <strong>SQL Injection (SQLi)</strong>, <strong>Cross-Site Scripting (XSS)</strong>,
          <strong>Security Header Inspection</strong>, and <strong>Guided Login Investigation</strong>
          in a safe, controlled environment.
        </p>
      </header>

      <!-- Navigation Tabs -->
      <nav class="ws-nav-tabs" role="tablist" aria-label="Web Security Modules">
        <button id="ws-tab-btn-sqli" type="button" class="ws-tab-btn active" role="tab" aria-selected="true" aria-controls="ws-tab-sqli" tabindex="0" data-ws-tab="sqli">
          1. SQL Injection (SQLi)
        </button>
        <button id="ws-tab-btn-xss" type="button" class="ws-tab-btn" role="tab" aria-selected="false" aria-controls="ws-tab-xss" tabindex="-1" data-ws-tab="xss">
          2. Cross-Site Scripting (XSS)
        </button>
        <button id="ws-tab-btn-headers" type="button" class="ws-tab-btn" role="tab" aria-selected="false" aria-controls="ws-tab-headers" tabindex="-1" data-ws-tab="headers">
          3. Security Header Inspector
        </button>
        <button id="ws-tab-btn-login" type="button" class="ws-tab-btn" role="tab" aria-selected="false" aria-controls="ws-tab-login" tabindex="-1" data-ws-tab="login">
          4. Guided Login Investigation
        </button>
      </nav>

      <!-- TAB 1: SQL Injection Section -->
      <section id="ws-tab-sqli" class="ws-section active" role="tabpanel" aria-labelledby="ws-tab-btn-sqli">
        <div class="ws-card">
          <div class="ws-card-header">
            <h2 id="sqli-heading" class="ws-card-title">SQL Injection: String Concatenation vs. Parameterization</h2>
            <span class="ws-badge ws-badge-simulated">Mock Simulation</span>
          </div>

          <p class="ws-text-muted" style="margin-top: 0; font-size: 0.9rem;">
            SQL Injection occurs when user-supplied input is directly concatenated into a database query string,
            allowing an attacker to alter the query's logical structure.
          </p>

          <!-- Input Form -->
          <div class="ws-form-group">
            <label class="ws-label" for="ws-sqli-input">Simulated Username Input Field:</label>
            <input type="text" id="ws-sqli-input" class="ws-input" placeholder="Type a username or click a preset..." value="alice" autocomplete="off" />
          </div>

          <!-- Presets -->
          <div class="ws-presets-wrapper">
            <div class="ws-presets-title">Quick Educational Presets:</div>
            <div class="ws-chip-group" id="ws-sqli-presets"></div>
          </div>

          <!-- Action Buttons -->
          <div class="ws-actions-row">
            <button id="ws-sqli-run-btn" class="ws-btn ws-btn-primary">
              <span>&gt;</span> Run Simulation
            </button>
            <button id="ws-sqli-reset-btn" class="ws-btn ws-btn-secondary">
              Reset to 'alice'
            </button>
          </div>
        </div>

        <!-- Comparison Grids -->
        <div class="ws-grid-2col">
          <!-- Vulnerable Column -->
          <div class="ws-card">
            <div class="ws-card-header">
              <h3 class="ws-card-title" style="font-size: 1.05rem;">[X] Vulnerable Approach</h3>
              <span class="ws-badge ws-badge-vulnerable">String Concatenation</span>
            </div>

            <div class="ws-code-panel">
              <div class="ws-code-panel-label label-vulnerable">Constructed SQL Query (Simulated)</div>
              <pre class="ws-code-pre" id="ws-sqli-vulnerable-query"></pre>
            </div>

            <div class="ws-code-panel-label label-neutral" style="margin-bottom: 0.4rem;">Simulated Query Results:</div>
            <div class="ws-table-wrapper">
              <table class="ws-table" id="ws-sqli-vulnerable-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Username</th>
                    <th>Role</th>
                    <th>Email</th>
                  </tr>
                </thead>
                <tbody id="ws-sqli-vulnerable-tbody"></tbody>
              </table>
            </div>

            <div id="ws-sqli-vulnerable-status" class="ws-status-banner" aria-live="polite"></div>
          </div>

          <!-- Secure Column -->
          <div class="ws-card">
            <div class="ws-card-header">
              <h3 class="ws-card-title" style="font-size: 1.05rem;">[OK] Secure Approach</h3>
              <span class="ws-badge ws-badge-secure">Parameterized Query</span>
            </div>

            <div class="ws-code-panel">
              <div class="ws-code-panel-label label-secure">Prepared Statement Template</div>
              <pre class="ws-code-pre"><span class="ws-code-keyword">SELECT</span> id, username, role, email \n<span class="ws-code-keyword">FROM</span> users \n<span class="ws-code-keyword">WHERE</span> username = <span class="ws-code-literal">?</span>;</pre>
            </div>

            <div class="ws-code-panel">
              <div class="ws-code-panel-label label-secure">Bound Parameter (Treated as Data Only)</div>
              <pre class="ws-code-pre" id="ws-sqli-secure-param"></pre>
            </div>

            <div class="ws-code-panel-label label-neutral" style="margin-bottom: 0.4rem;">Parameterized Results:</div>
            <div class="ws-table-wrapper">
              <table class="ws-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Username</th>
                    <th>Role</th>
                    <th>Email</th>
                  </tr>
                </thead>
                <tbody id="ws-sqli-secure-tbody"></tbody>
              </table>
            </div>

            <div id="ws-sqli-secure-status" class="ws-status-banner" aria-live="polite"></div>
          </div>
        </div>

        <!-- Educational Explanation Card -->
        <div class="ws-explanation-box">
          <h4 class="ws-explanation-title">Why Parameterized Queries Stop SQL Injection</h4>
          <div class="ws-explanation-text">
            <p>
              In a <strong>vulnerable query</strong>, the database compiles the query after user input has already been glued in.
              Characters like <code>'</code>, <code>OR</code>, and <code>--</code> are treated as database syntax, changing the meaning of the query.
            </p>
            <p>
              In a <strong>parameterized query (Prepared Statement)</strong>, the database compiles the SQL code structure <em>first</em>.
              The input is sent separately as a literal data parameter (the <code>?</code> placeholder). Even if the user submits
              <code>' OR '1'='1</code>, the database searches literally for a username matching that exact character sequence.
            </p>
          </div>
        </div>
      </section>

      <!-- TAB 2: Cross-Site Scripting (XSS) Section -->
      <section id="ws-tab-xss" class="ws-section" role="tabpanel" aria-labelledby="ws-tab-btn-xss">
        <div class="ws-card">
          <div class="ws-card-header">
            <h2 id="xss-heading" class="ws-card-title">Cross-Site Scripting (XSS): Code vs. Data in HTML</h2>
            <span class="ws-badge ws-badge-simulated">Safe Educational Demo</span>
          </div>

          <p class="ws-text-muted" style="margin-top: 0; font-size: 0.9rem;">
            XSS happens when untrusted user input is injected into an HTML page without proper encoding or sanitization,
            tricking the browser into executing malicious JavaScript in the victim's session.
          </p>

          <!-- Input Form -->
          <div class="ws-form-group">
            <label class="ws-label" for="ws-xss-input">Simulated Comment or User Profile Field:</label>
            <input type="text" id="ws-xss-input" class="ws-input" placeholder="Type some text or click a sample XSS payload..." value="Welcome to CyberLab!" autocomplete="off" />
          </div>

          <!-- Presets -->
          <div class="ws-presets-wrapper">
            <div class="ws-presets-title">Sample Inputs & Payloads:</div>
            <div class="ws-chip-group" id="ws-xss-presets"></div>
          </div>

          <!-- Action Buttons -->
          <div class="ws-actions-row">
            <button id="ws-xss-run-btn" class="ws-btn ws-btn-primary">
              <span>&gt;</span> Evaluate Input
            </button>
            <button id="ws-xss-reset-btn" class="ws-btn ws-btn-secondary">
              Reset to Normal Text
            </button>
          </div>
        </div>

        <!-- Comparison Grids -->
        <div class="ws-grid-2col">
          <!-- Unsafe Pattern (Code Snippet Only) -->
          <div class="ws-card">
            <div class="ws-card-header">
              <h3 class="ws-card-title" style="font-size: 1.05rem;">[X] Unsafe Pattern: innerHTML Assignment</h3>
              <span class="ws-badge ws-badge-vulnerable">Vulnerable Pattern</span>
            </div>

            <div class="ws-code-panel">
              <div class="ws-code-panel-label label-vulnerable">Vulnerable Code Snippet (Non-Executable Code View)</div>
              <pre class="ws-code-pre" id="ws-xss-unsafe-code-view"></pre>
            </div>

            <div class="ws-status-banner ws-status-alert">
              <span>[!]</span>
              <div>
                <strong>Why this is dangerous:</strong>
                <p style="margin: 0.35rem 0 0 0; font-size: 0.84rem;">
                  Passing unescaped input to <code>innerHTML</code> causes the browser's HTML parser to interpret characters like
                  <code>&lt;</code> and <code>&gt;</code> as new markup, executing script tags or inline event handlers like <code>onerror</code>.
                </p>
              </div>
            </div>

            <div id="ws-xss-analysis-banner" style="margin-top: 1rem;" aria-live="polite"></div>
          </div>

          <!-- Safe Live Preview -->
          <div class="ws-card">
            <div class="ws-card-header">
              <h3 class="ws-card-title" style="font-size: 1.05rem;">[OK] Safe Live Preview: textContent Rendering</h3>
              <span class="ws-badge ws-badge-secure">Guaranteed Safe</span>
            </div>

            <div class="ws-code-panel">
              <div class="ws-code-panel-label label-secure">Secure Code Pattern</div>
              <pre class="ws-code-pre">// Safe DOM property -- assigns data as pure text, NEVER as markup:
<span class="ws-code-literal">element</span>.<span class="ws-code-keyword">textContent</span> = userInput;</pre>
            </div>

            <div class="ws-code-panel-label label-neutral" style="margin-bottom: 0.4rem;">
              Live Browser Output (Rendered via textContent):
            </div>
            <!-- The preview element: MUST only be populated via .textContent -->
            <div id="ws-xss-live-preview" class="ws-preview-box"></div>

            <div class="ws-status-banner ws-status-success">
              <span>[SAFE]</span>
              <div>
                <strong>Safe Defense:</strong>
                <p style="margin: 0.35rem 0 0 0; font-size: 0.84rem;">
                  Using <code>textContent</code> instructs the browser to treat every character as literal text.
                  HTML tags are rendered visible on the screen instead of being parsed as runnable code.
                </p>
              </div>
            </div>
          </div>
        </div>

        <!-- Entity Escaping Explanation Box -->
        <div class="ws-explanation-box">
          <h4 class="ws-explanation-title">HTML Entity Escaping (Contextual Encoding)</h4>
          <div class="ws-explanation-text">
            <p>
              When user data must be output into an HTML document, dangerous characters should be transformed
              into their safe HTML entity representations:
            </p>

            <div class="ws-entity-grid">
              <div class="ws-entity-item"><span class="ws-entity-char">&amp;</span> &rarr; <span class="ws-entity-encoded">&amp;amp;</span></div>
              <div class="ws-entity-item"><span class="ws-entity-char">&lt;</span> &rarr; <span class="ws-entity-encoded">&amp;lt;</span></div>
              <div class="ws-entity-item"><span class="ws-entity-char">&gt;</span> &rarr; <span class="ws-entity-encoded">&amp;gt;</span></div>
              <div class="ws-entity-item"><span class="ws-entity-char">&quot;</span> &rarr; <span class="ws-entity-encoded">&amp;quot;</span></div>
              <div class="ws-entity-item"><span class="ws-entity-char">&#39;</span> &rarr; <span class="ws-entity-encoded">&amp;#x27;</span></div>
            </div>

            <div style="margin-top: 1rem;">
              <strong>Your Input Safely Encoded:</strong>
              <div class="ws-code-panel" style="margin-top: 0.4rem; margin-bottom: 0.5rem;">
                <pre class="ws-code-pre" id="ws-xss-escaped-output"></pre>
              </div>
            </div>

            <div style="margin-top: 1.25rem;">
              <strong>Common Types of XSS:</strong>
              <ul style="margin: 0.5rem 0 0 1.2rem; padding: 0; line-height: 1.6; font-size: 0.88rem;">
                <li><strong>Reflected XSS:</strong> Malicious payload is delivered in a request (like a URL parameter) and immediately bounced back in the response page.</li>
                <li><strong>Stored (Persistent) XSS:</strong> The payload is saved in a database (like a forum post or profile bio) and served to every user who views that page.</li>
                <li><strong>DOM-based XSS:</strong> Vulnerable client-side JavaScript reads input directly from a source (like <code>location.hash</code>) and unsafely writes it into the DOM.</li>
              </ul>
            </div>
          </div>
        </div>
      </section>

      <!-- TAB 3: Security Header Inspector Section -->
      <section id="ws-tab-headers" class="ws-section" role="tabpanel" aria-labelledby="ws-tab-btn-headers">
        <div class="ws-card">
          <div class="ws-card-header">
            <h2 id="headers-heading" class="ws-card-title">Security Header Inspector (Predefined HTTP Samples)</h2>
            <span class="ws-badge ws-badge-simulated">Local Simulation</span>
          </div>

          <p class="ws-text-muted" style="margin-top: 0; font-size: 0.9rem;">
            HTTP response headers tell the browser which security protections to enforce. Select a predefined server profile
            below to inspect how missing, weak, or hardened headers affect browser security.
          </p>

          <div class="ws-presets-wrapper">
            <div class="ws-presets-title">Select Predefined HTTP Response Profile:</div>
            <div class="ws-profile-group" id="ws-header-profiles"></div>
          </div>
        </div>

        <div id="ws-header-posture" class="ws-posture-card" aria-live="polite"></div>

        <div class="ws-card">
          <div class="ws-card-header">
            <h3 class="ws-card-title" style="font-size: 1.05rem;">Simulated HTTP Response Headers</h3>
            <span class="ws-badge">Static Sample</span>
          </div>
          <div class="ws-code-panel" style="margin-bottom: 0;">
            <div class="ws-code-panel-label label-neutral">Sample Response Block</div>
            <pre class="ws-code-pre" id="ws-header-raw-view"></pre>
          </div>
        </div>

        <div id="ws-header-list" class="ws-header-list"></div>
      </section>

      <!-- TAB 4: Guided Login Investigation Section -->
      <section id="ws-tab-login" class="ws-section" role="tabpanel" aria-labelledby="ws-tab-btn-login">
        <div class="ws-card">
          <div class="ws-card-header">
            <h2 id="login-heading" class="ws-card-title">Guided Login Security Investigation</h2>
            <span class="ws-badge ws-badge-simulated">Isolated Mock Data</span>
          </div>

          <p class="ws-text-muted" style="margin-top: 0; font-size: 0.9rem;">
            Investigate common authentication flaws using isolated mock accounts (no real database or live auth API is used).
            Choose a guided scenario or test inputs below to compare vulnerable versus secure login handling.
          </p>

          <div class="ws-presets-wrapper" style="margin-bottom: 1rem;">
            <div class="ws-presets-title">Guided Investigation Scenarios:</div>
            <div class="ws-profile-group" id="ws-login-scenarios"></div>
          </div>

          <div class="ws-login-inputs">
            <div class="ws-form-group">
              <label class="ws-label" for="ws-login-username">Mock Username Input:</label>
              <input type="text" id="ws-login-username" class="ws-input" value="alex.chen" autocomplete="off" />
            </div>
            <div class="ws-form-group">
              <label class="ws-label" for="ws-login-password">Mock Password Input:</label>
              <input type="text" id="ws-login-password" class="ws-input" value="demo-pass-101" autocomplete="off" />
            </div>
          </div>

          <div class="ws-actions-row">
            <button id="ws-login-run-btn" class="ws-btn ws-btn-primary" type="button">
              <span>&gt;</span> Run Investigation
            </button>
            <button id="ws-login-reset-btn" class="ws-btn ws-btn-secondary" type="button">
              Reset to Normal Login
            </button>
          </div>
        </div>

        <div class="ws-grid-2col">
          <div class="ws-card">
            <div class="ws-card-header">
              <h3 class="ws-card-title" style="font-size: 1.05rem;">[X] Vulnerable Login Behavior</h3>
              <span class="ws-badge ws-badge-vulnerable">Insecure Pattern</span>
            </div>
            <div class="ws-code-panel">
              <div class="ws-code-panel-label label-vulnerable">Simulated Concatenated Auth Query</div>
              <pre class="ws-code-pre" id="ws-login-vuln-query"></pre>
            </div>
            <div id="ws-login-vuln-status" class="ws-status-banner" aria-live="polite"></div>
          </div>

          <div class="ws-card">
            <div class="ws-card-header">
              <h3 class="ws-card-title" style="font-size: 1.05rem;">[OK] Secure Parameterized Lookup &amp; Auth Design</h3>
              <span class="ws-badge ws-badge-secure">Recommended Pattern</span>
            </div>
            <div class="ws-code-panel">
              <div class="ws-code-panel-label label-secure">Parameterized Lookup + Conceptual Salted KDF</div>
              <pre class="ws-code-pre" id="ws-login-sec-query"></pre>
            </div>
            <div id="ws-login-sec-status" class="ws-status-banner" aria-live="polite"></div>
          </div>
        </div>

        <div class="ws-card">
          <div class="ws-card-header">
            <h3 class="ws-card-title" style="font-size: 1.05rem;">Step-by-Step Investigation Breakdown</h3>
            <span class="ws-badge">Guided Walkthrough</span>
          </div>
          <div id="ws-login-steps" class="ws-step-list"></div>
        </div>

        <div class="ws-card">
          <div class="ws-card-header">
            <h3 class="ws-card-title" style="font-size: 1.05rem;">Plaintext Storage vs. Salted Password Hashing (Conceptual)</h3>
            <span class="ws-badge ws-badge-secure">Educational Comparison</span>
          </div>
          <p class="ws-text-muted" style="margin-top: 0; font-size: 0.88rem;">
            This client-side demo checks <code>demoPassword</code> against isolated mock data and does not run real cryptography.
            In real systems, never store plaintext passwords -- use <strong>Argon2id</strong>, <strong>scrypt</strong>, or
            <strong>bcrypt</strong> with a unique per-user random salt and constant-time digest comparison so a leaked database
            does not expose user passwords.
          </p>
          <div class="ws-table-wrapper">
            <table class="ws-table">
              <thead>
                <tr>
                  <th>Mock User</th>
                  <th>Insecure Plaintext Column (Used by Mock Demo)</th>
                  <th>Fictional Educational Salt Example</th>
                  <th>Fictional Educational Hash Example (Not Used for Auth)</th>
                </tr>
              </thead>
              <tbody id="ws-login-storage-tbody"></tbody>
            </table>
          </div>
        </div>

        <div class="ws-explanation-box">
          <h4 class="ws-explanation-title">Quick Learner Check</h4>
          <p class="ws-explanation-text" style="margin-bottom: 0.5rem;">
            Check your understanding of authentication security (local practice -- use the Start Quiz button below for your graded module quiz):
          </p>
          <div id="ws-login-checks"></div>
        </div>
      </section>
    `;
  }

  // ---------------------------------------------------------------------------
  // 6. Tab Navigation Logic
  // ---------------------------------------------------------------------------
  /**
   * Switches between the SQL Injection and XSS views.
   */
  function setupTabNavigation(container) {
    const tabButtons = Array.from(container.querySelectorAll('.ws-tab-btn'));
    const sections = {
      sqli: container.querySelector('#ws-tab-sqli'),
      xss: container.querySelector('#ws-tab-xss'),
      headers: container.querySelector('#ws-tab-headers'),
      login: container.querySelector('#ws-tab-login')
    };

    function activateTab(targetBtn, shouldFocus) {
      const targetTab = targetBtn.dataset.wsTab;

      tabButtons.forEach(b => {
        const isSelected = b === targetBtn;
        b.classList.toggle('active', isSelected);
        b.setAttribute('aria-selected', String(isSelected));
        b.setAttribute('tabindex', isSelected ? '0' : '-1');
      });

      Object.keys(sections).forEach(key => {
        if (sections[key]) {
          sections[key].classList.toggle('active', key === targetTab);
        }
      });

      if (shouldFocus) {
        targetBtn.focus();
      }
    }

    tabButtons.forEach((btn, idx) => {
      btn.addEventListener('click', () => activateTab(btn, false));
      btn.addEventListener('keydown', e => {
        if (!tabButtons.length) return;
        let nextIdx = null;
        if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabButtons.length;
        else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = tabButtons.length - 1;

        if (nextIdx !== null) {
          e.preventDefault();
          activateTab(tabButtons[nextIdx], true);
        }
      });
    });
  }

  // ---------------------------------------------------------------------------
  // 7. SQL Injection Educational Simulation
  // ---------------------------------------------------------------------------
  /**
   * Configures the SQL Injection interactive simulator.
   */
  function setupSqlInjectionDemo(container) {
    const inputEl = container.querySelector('#ws-sqli-input');
    const presetsContainer = container.querySelector('#ws-sqli-presets');
    const runBtn = container.querySelector('#ws-sqli-run-btn');
    const resetBtn = container.querySelector('#ws-sqli-reset-btn');

    const vulnerableQueryEl = container.querySelector('#ws-sqli-vulnerable-query');
    const vulnerableTbody = container.querySelector('#ws-sqli-vulnerable-tbody');
    const vulnerableStatus = container.querySelector('#ws-sqli-vulnerable-status');

    const secureParamEl = container.querySelector('#ws-sqli-secure-param');
    const secureTbody = container.querySelector('#ws-sqli-secure-tbody');
    const secureStatus = container.querySelector('#ws-sqli-secure-status');

    // Populate Presets
    SQLI_PRESETS.forEach(preset => {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = `ws-chip ${preset.type === 'danger' ? 'ws-chip-danger' : ''}`;
      chip.textContent = preset.label;
      chip.addEventListener('click', () => {
        inputEl.value = preset.value;
        runSimulation();
      });
      presetsContainer.appendChild(chip);
    });

    /**
     * Executes the educational simulation based on the input text.
     */
    function runSimulation() {
      const rawInput = inputEl.value;

      // 1. Display the constructed vulnerable SQL query with highlighting
      // NOTE: We build DOM nodes safely to prevent any injection in our own UI.
      vulnerableQueryEl.textContent = ''; // clear
      const queryPart1 = document.createTextNode("SELECT id, username, role, email FROM users WHERE username = '");
      const highlightedInput = document.createElement('span');
      highlightedInput.className = 'ws-highlight-injected';
      highlightedInput.textContent = rawInput;
      const queryPart2 = document.createTextNode("';");

      vulnerableQueryEl.appendChild(queryPart1);
      vulnerableQueryEl.appendChild(highlightedInput);
      vulnerableQueryEl.appendChild(queryPart2);

      // 2. Detect if an educational SQL injection pattern is simulated
      const isSimulatedBypass = isSimulatedSqliPayload(rawInput);
      const normalizedInput = rawInput.trim().toLowerCase();

      // 3. Render Simulated Vulnerable Results
      vulnerableTbody.replaceChildren();
      if (isSimulatedBypass) {
        // In a vulnerable query, an injection bypass causes all records to be returned
        MOCK_USERS.forEach(user => {
          vulnerableTbody.appendChild(createTableRow(user));
        });

        setBannerContent(
          vulnerableStatus,
          'ws-status-alert',
          '[ALERT]',
          '[Simulated Vulnerability Triggered]',
          `The input modified the query logic! The clause evaluated to TRUE, returning ${MOCK_USERS.length} user records including administrator data.`
        );
      } else {
        // Normal string search match
        const matched = MOCK_USERS.filter(u => u.username.toLowerCase() === normalizedInput);
        if (matched.length > 0) {
          matched.forEach(user => vulnerableTbody.appendChild(createTableRow(user)));
          setBannerContent(
            vulnerableStatus,
            'ws-status-info',
            '[INFO]',
            'Normal Search Result:',
            `Matched ${matched.length} user record for "${rawInput}".`
          );
        } else {
          vulnerableTbody.appendChild(createEmptyRow('No matching records found.'));
          setBannerContent(
            vulnerableStatus,
            'ws-status-info',
            '[INFO]',
            'No Match:',
            `No user named "${rawInput}" exists.`
          );
        }
      }

      // 4. Render Secure Parameterized Query Results
      secureParamEl.textContent = `Parameter value: ${JSON.stringify(rawInput)} (Type: string)`;

      secureTbody.replaceChildren();
      // Parameterized query always compares the complete normalized input as a literal value
      const secureMatched = MOCK_USERS.filter(u => u.username.toLowerCase() === normalizedInput);

      if (secureMatched.length > 0) {
        secureMatched.forEach(user => secureTbody.appendChild(createTableRow(user)));
        setBannerContent(
          secureStatus,
          'ws-status-success',
          '[OK]',
          'Safe Match:',
          `Matched literal username "${rawInput}". Query compiled safely without syntax changes.`
        );
      } else {
        secureTbody.appendChild(createEmptyRow('No records matched this literal value.'));
        setBannerContent(
          secureStatus,
          'ws-status-success',
          '[OK]',
          isSimulatedBypass ? 'Injection Blocked by Design:' : 'No Literal Match:',
          isSimulatedBypass
            ? [
                'The database searched literally for a username matching the entire string ',
                { code: rawInput },
                ' without parsing it as SQL syntax. Since no user has that exact name, 0 rows returned.'
              ]
            : [
                'No user with literal username ',
                { code: rawInput },
                ' exists.'
              ]
        );
      }
    }

    // Helper: Create safe table row using DOM APIs
    function createTableRow(user) {
      const tr = document.createElement('tr');

      const tdId = document.createElement('td');
      tdId.textContent = String(user.id);

      const tdUsername = document.createElement('td');
      const strongUser = document.createElement('strong');
      strongUser.textContent = user.username;
      tdUsername.appendChild(strongUser);

      const tdRole = document.createElement('td');
      tdRole.textContent = user.role;

      const tdEmail = document.createElement('td');
      tdEmail.textContent = user.email;

      tr.appendChild(tdId);
      tr.appendChild(tdUsername);
      tr.appendChild(tdRole);
      tr.appendChild(tdEmail);
      return tr;
    }

    function createEmptyRow(message) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.className = 'ws-table-empty';
      td.textContent = message;
      tr.appendChild(td);
      return tr;
    }

    // Bind event listeners
    runBtn.addEventListener('click', runSimulation);
    inputEl.addEventListener('keyup', e => {
      if (e.key === 'Enter') runSimulation();
    });
    resetBtn.addEventListener('click', () => {
      inputEl.value = 'alice';
      runSimulation();
    });

    // Run once initially to populate default view
    runSimulation();
  }

  // ---------------------------------------------------------------------------
  // 8. Cross-Site Scripting (XSS) Educational Simulation
  // ---------------------------------------------------------------------------
  /**
   * Configures the safe, non-executable XSS educational simulator.
   * NEVER assigns user input to innerHTML.
   */
  function setupXssDemo(container) {
    const inputEl = container.querySelector('#ws-xss-input');
    const presetsContainer = container.querySelector('#ws-xss-presets');
    const runBtn = container.querySelector('#ws-xss-run-btn');
    const resetBtn = container.querySelector('#ws-xss-reset-btn');

    const unsafeCodeView = container.querySelector('#ws-xss-unsafe-code-view');
    const livePreview = container.querySelector('#ws-xss-live-preview');
    const analysisBanner = container.querySelector('#ws-xss-analysis-banner');
    const escapedOutput = container.querySelector('#ws-xss-escaped-output');

    // Populate Presets
    XSS_PRESETS.forEach(preset => {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = `ws-chip ${preset.type === 'danger' ? 'ws-chip-danger' : ''}`;
      chip.textContent = preset.label;
      chip.addEventListener('click', () => {
        inputEl.value = preset.value;
        runEvaluation();
      });
      presetsContainer.appendChild(chip);
    });

    /**
     * Evaluates the text input and updates the educational comparisons.
     */
    function runEvaluation() {
      const rawInput = inputEl.value;

      // 1. Show the unsafe code pattern strictly as a non-executable code view
      // We set textContent on unsafeCodeView to guarantee NO browser execution:
      unsafeCodeView.textContent =
        `// INSECURE WEB CODE:\n` +
        `const userInput = ${JSON.stringify(rawInput)};\n` +
        `document.getElementById("output").innerHTML = "Welcome, " + userInput;`;

      // 2. Safe Live Preview: STRICTLY USING textContent
      // This is safe because textContent treats all tags as literal printable text.
      if (rawInput.trim() === '') {
        livePreview.replaceChildren();
        const emptySpan = document.createElement('span');
        emptySpan.className = 'ws-preview-empty';
        emptySpan.textContent = '(Input is empty. Type something above to see live preview.)';
        livePreview.appendChild(emptySpan);
      } else {
        livePreview.textContent = rawInput;
      }

      // 3. Show the safely escaped HTML representation
      escapedOutput.textContent = escapeHtml(rawInput);

      // 4. Educational Analysis of the Input (strictly static classification, no execution)
      const hasScriptTag = /<script\b/i.test(rawInput);
      const hasEventHandler = /\bon[a-z]+\s*=/i.test(rawInput);
      const hasJavascriptUri = /\bjavascript\s*:/i.test(rawInput);
      const hasHtmlTag = /<[a-z][\s\S]*>/i.test(rawInput);

      if (hasScriptTag || hasEventHandler || hasJavascriptUri) {
        const detectedParts = [];
        if (hasScriptTag) detectedParts.push('<script> tag');
        if (hasEventHandler) detectedParts.push('inline event handler');
        if (hasJavascriptUri) detectedParts.push('javascript: URI');

        setBannerContent(
          analysisBanner,
          'ws-status-alert',
          '[ALERT]',
          'Dangerous Payload Detected:',
          [
            `This input contains executable tags, URIs, or event handlers (${detectedParts.join(', ')}). If passed to `,
            { code: 'innerHTML' },
            " on an unsecured website, this would run arbitrary code in the user's browser."
          ]
        );
      } else if (hasHtmlTag) {
        setBannerContent(
          analysisBanner,
          'ws-status-warning',
          '[WARN]',
          'HTML Markup Detected:',
          'Input contains HTML tags. While not necessarily a malicious script, injecting raw HTML can alter page layout (HTML injection) or lead to defacement.'
        );
      } else {
        setBannerContent(
          analysisBanner,
          'ws-status-success',
          '[OK]',
          'Harmless Plain Text:',
          'This input does not contain HTML tags, javascript: URIs, or event attributes.'
        );
      }
    }

    // Bind event listeners
    runBtn.addEventListener('click', runEvaluation);
    inputEl.addEventListener('keyup', e => {
      if (e.key === 'Enter') runEvaluation();
    });
    resetBtn.addEventListener('click', () => {
      inputEl.value = 'Welcome to CyberLab!';
      runEvaluation();
    });

    // Run once initially to populate default view
    runEvaluation();
  }

  // ---------------------------------------------------------------------------
  // 8B. Security Header Inspector (Predefined Static HTTP Samples)
  // ---------------------------------------------------------------------------
  /**
   * Configures the client-side Security Header Inspector using static profiles.
   * Makes NO network requests and inspects predefined samples only.
   */
  function setupHeaderInspectorDemo(container) {
    const profilesEl = container.querySelector('#ws-header-profiles');
    const postureEl = container.querySelector('#ws-header-posture');
    const rawViewEl = container.querySelector('#ws-header-raw-view');
    const listEl = container.querySelector('#ws-header-list');

    if (!profilesEl || !postureEl || !rawViewEl || !listEl) return;

    let activeProfileId = 'legacy';

    // Render profile buttons safely
    Object.values(HEADER_PROFILES).forEach(profile => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'ws-profile-btn';
      btn.dataset.profileId = profile.id;
      btn.setAttribute('aria-pressed', String(profile.id === activeProfileId));
      btn.textContent = profile.label;
      btn.addEventListener('click', () => {
        activeProfileId = profile.id;
        renderProfile(profile.id);
      });
      profilesEl.appendChild(btn);
    });

    function renderProfile(profileId) {
      const profile = HEADER_PROFILES[profileId] || HEADER_PROFILES.legacy;

      // Update active button state
      profilesEl.querySelectorAll('.ws-profile-btn').forEach(btn => {
        const isActive = btn.dataset.profileId === profile.id;
        btn.classList.toggle('active', isActive);
        btn.setAttribute('aria-pressed', String(isActive));
      });

      // Count statuses
      let presentCount = 0;
      let weakCount = 0;
      let missingCount = 0;

      HEADER_DEFINITIONS.forEach(def => {
        const state = profile.headers[def.name];
        if (!state || state.status === 'missing') missingCount += 1;
        else if (state.status === 'weak') weakCount += 1;
        else presentCount += 1;
      });

      // 1. Overall Security Assessment Card (safe DOM construction)
      postureEl.replaceChildren();
      const meta = document.createElement('div');
      meta.className = 'ws-posture-meta';

      const title = document.createElement('h3');
      title.className = 'ws-posture-title';
      title.textContent = `${profile.label} -- Overall Assessment`;

      const summary = document.createElement('p');
      summary.className = 'ws-posture-summary';
      summary.textContent = `${profile.summary} (${presentCount} present, ${weakCount} weak, ${missingCount} missing)`;

      meta.appendChild(title);
      meta.appendChild(summary);

      const grade = document.createElement('span');
      grade.className = `ws-grade-badge ${profile.gradeClass}`;
      grade.textContent = profile.gradeLabel;

      postureEl.appendChild(meta);
      postureEl.appendChild(grade);

      // 2. Simulated Raw HTTP Response Block (strictly textContent)
      const rawLines = [
        profile.statusLine,
        'Content-Type: text/html; charset=UTF-8'
      ];
      HEADER_DEFINITIONS.forEach(def => {
        const entry = profile.headers[def.name];
        if (entry && entry.value) {
          rawLines.push(`${def.name}: ${entry.value}`);
        }
      });
      rawViewEl.textContent = rawLines.join('\n');

      // 3. Per-Header Inspection Cards
      listEl.replaceChildren();
      HEADER_DEFINITIONS.forEach(def => {
        const entry = profile.headers[def.name] || { status: 'missing', value: null, note: 'Not sent by server.' };

        const card = document.createElement('div');
        card.className = 'ws-header-item';

        const top = document.createElement('div');
        top.className = 'ws-header-top';

        const nameEl = document.createElement('span');
        nameEl.className = 'ws-header-name';
        nameEl.textContent = def.name;

        const statusEl = document.createElement('span');
        const statusClass =
          entry.status === 'present'
            ? 'ws-status-present'
            : entry.status === 'weak'
              ? 'ws-status-weak'
              : 'ws-status-missing';
        statusEl.className = `ws-status-pill ${statusClass}`;
        statusEl.textContent = entry.status;

        top.appendChild(nameEl);
        top.appendChild(statusEl);
        card.appendChild(top);

        const valueEl = document.createElement('div');
        valueEl.className = 'ws-header-value';
        valueEl.textContent = entry.value ? `${def.name}: ${entry.value}` : '(Header omitted from HTTP response)';
        card.appendChild(valueEl);

        const purposeP = document.createElement('p');
        purposeP.className = 'ws-header-detail';
        const purposeStrong = document.createElement('strong');
        purposeStrong.textContent = 'What it does: ';
        purposeP.appendChild(purposeStrong);
        purposeP.appendChild(document.createTextNode(def.purpose));
        card.appendChild(purposeP);

        const riskP = document.createElement('p');
        riskP.className = 'ws-header-detail';
        const riskStrong = document.createElement('strong');
        riskStrong.textContent = entry.status === 'present' ? 'Status note: ' : 'Risk when missing/weak: ';
        riskP.appendChild(riskStrong);
        riskP.appendChild(
          document.createTextNode(entry.status === 'present' ? entry.note : `${entry.note} ${def.risk}`)
        );
        card.appendChild(riskP);

        listEl.appendChild(card);
      });
    }

    renderProfile(activeProfileId);
  }

  // ---------------------------------------------------------------------------
  // 8C. Guided Login Investigation (Isolated Mock Data Only)
  // ---------------------------------------------------------------------------
  /**
   * Configures the client-side Guided Login Investigation tab.
   * Uses strictly isolated mock accounts; never touches real auth APIs or cyberlab.db.
   */
  function setupLoginInvestigationDemo(container) {
    const scenariosEl = container.querySelector('#ws-login-scenarios');
    const usernameInput = container.querySelector('#ws-login-username');
    const passwordInput = container.querySelector('#ws-login-password');
    const runBtn = container.querySelector('#ws-login-run-btn');
    const resetBtn = container.querySelector('#ws-login-reset-btn');

    const vulnQueryEl = container.querySelector('#ws-login-vuln-query');
    const vulnStatusEl = container.querySelector('#ws-login-vuln-status');
    const secQueryEl = container.querySelector('#ws-login-sec-query');
    const secStatusEl = container.querySelector('#ws-login-sec-status');
    const stepsEl = container.querySelector('#ws-login-steps');
    const storageTbody = container.querySelector('#ws-login-storage-tbody');
    const checksEl = container.querySelector('#ws-login-checks');

    if (
      !scenariosEl || !usernameInput || !passwordInput || !runBtn || !resetBtn ||
      !vulnQueryEl || !vulnStatusEl || !secQueryEl || !secStatusEl ||
      !stepsEl || !storageTbody || !checksEl
    ) {
      return;
    }

    let activeScenarioKey = 'normal';

    // Populate Scenario Buttons
    Object.keys(LOGIN_SCENARIOS).forEach(key => {
      const scenario = LOGIN_SCENARIOS[key];
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'ws-profile-btn';
      btn.dataset.scenarioKey = key;
      btn.setAttribute('aria-pressed', String(key === activeScenarioKey));
      btn.textContent = scenario.label;
      btn.addEventListener('click', () => {
        activeScenarioKey = key;
        usernameInput.value = scenario.username;
        passwordInput.value = scenario.password;
        runInvestigation();
      });
      scenariosEl.appendChild(btn);
    });

    function syncScenarioButtons() {
      scenariosEl.querySelectorAll('.ws-profile-btn').forEach(btn => {
        const isActive = Boolean(activeScenarioKey && btn.dataset.scenarioKey === activeScenarioKey);
        btn.classList.toggle('active', isActive);
        btn.setAttribute('aria-pressed', String(isActive));
      });
    }

    function renderStorageTable() {
      storageTbody.replaceChildren();
      MOCK_LOGIN_ACCOUNTS.forEach(acc => {
        const tr = document.createElement('tr');

        const tdUser = document.createElement('td');
        tdUser.textContent = acc.username;

        const tdPlain = document.createElement('td');
        tdPlain.className = 'ws-text-danger';
        tdPlain.textContent = acc.demoPassword;

        const tdSalt = document.createElement('td');
        tdSalt.textContent = acc.illustrativeSalt;

        const tdHash = document.createElement('td');
        tdHash.className = 'ws-text-success';
        tdHash.textContent = acc.illustrativeHashExample;

        tr.appendChild(tdUser);
        tr.appendChild(tdPlain);
        tr.appendChild(tdSalt);
        tr.appendChild(tdHash);
        storageTbody.appendChild(tr);
      });
    }

    function renderCheckQuestions() {
      checksEl.replaceChildren();
      LOGIN_CHECK_QUESTIONS.forEach((q, qIdx) => {
        const card = document.createElement('div');
        card.className = 'ws-check-card';

        const qTitle = document.createElement('p');
        qTitle.className = 'ws-check-question';
        qTitle.textContent = `${qIdx + 1}. ${q.question}`;
        card.appendChild(qTitle);

        const optionsWrap = document.createElement('div');
        optionsWrap.className = 'ws-check-options';

        const feedback = document.createElement('p');
        feedback.className = 'ws-check-feedback';
        feedback.setAttribute('aria-live', 'polite');
        feedback.textContent = 'Select an option to check your understanding.';

        q.options.forEach((optText, optIdx) => {
          const optBtn = document.createElement('button');
          optBtn.type = 'button';
          optBtn.className = 'ws-check-opt';
          optBtn.setAttribute('aria-pressed', 'false');
          optBtn.textContent = optText;

          optBtn.addEventListener('click', () => {
            optionsWrap.querySelectorAll('.ws-check-opt').forEach(b => {
              b.classList.remove('correct', 'incorrect');
              b.setAttribute('aria-pressed', 'false');
            });
            feedback.classList.remove('ws-feedback-correct', 'ws-feedback-incorrect');
            optBtn.setAttribute('aria-pressed', 'true');

            if (optIdx === q.correctIndex) {
              optBtn.classList.add('correct');
              feedback.classList.add('ws-feedback-correct');
              feedback.textContent = `Correct! ${q.explanation}`;
            } else {
              optBtn.classList.add('incorrect');
              feedback.classList.add('ws-feedback-incorrect');
              feedback.textContent = `Not quite. ${q.explanation}`;
            }
          });

          optionsWrap.appendChild(optBtn);
        });

        card.appendChild(optionsWrap);
        card.appendChild(feedback);
        checksEl.appendChild(card);
      });
    }

    function runInvestigation() {
      const userVal = usernameInput.value;
      const passVal = passwordInput.value;

      // Update active scenario chip highlight
      syncScenarioButtons();

      // 1. Build simulated vulnerable query safely via DOM text nodes
      vulnQueryEl.replaceChildren();
      vulnQueryEl.appendChild(document.createTextNode("SELECT id, username, role FROM mock_accounts WHERE username = '"));
      const injectedUserSpan = document.createElement('span');
      injectedUserSpan.className = 'ws-highlight-injected';
      injectedUserSpan.textContent = userVal;
      vulnQueryEl.appendChild(injectedUserSpan);
      vulnQueryEl.appendChild(document.createTextNode("' AND password = '"));
      const injectedPassSpan = document.createElement('span');
      injectedPassSpan.className = 'ws-highlight-injected';
      injectedPassSpan.textContent = passVal;
      vulnQueryEl.appendChild(injectedPassSpan);
      vulnQueryEl.appendChild(document.createTextNode("';"));

      // 2. Build secure parameterized query representation
      secQueryEl.textContent =
        `SELECT id, username, role, password_hash FROM mock_accounts WHERE username = ?;\n` +
        `-- Bound parameter: ${JSON.stringify(userVal)}\n` +
        `-- Mock demo checks demoPassword in JS; real systems verify Argon2id, scrypt, or bcrypt hashes`;

      // 3. Evaluate mock outcomes
      // Username-field SQLi can bypass directly; password-field SQLi only bypasses when username matches an account.
      const exactAccount = MOCK_LOGIN_ACCOUNTS.find(a => a.username === userVal);
      const validPassword = Boolean(exactAccount && exactAccount.demoPassword === passVal);

      const isUserSqli = isSimulatedSqliPayload(userVal);
      const isPassSqli = isSimulatedSqliPayload(passVal);
      const isSqliBypass = isUserSqli || (Boolean(exactAccount) && isPassSqli);

      let stepItems = [];

      if (isSqliBypass) {
        const sqliFieldLabel = isUserSqli && isPassSqli
          ? 'username and password fields'
          : isUserSqli
            ? 'username field'
            : 'password field';

        const vulnTitle = exactAccount
          ? `[Simulated Bypass] Authentication bypassed for entered account "${exactAccount.username}" without valid password!`
          : '[Simulated Bypass] Authentication bypassed without valid credentials (first matching mock record returned)!';

        setBannerContent(
          vulnStatusEl,
          'ws-status-alert',
          '[ALERT]',
          vulnTitle,
          `The injected SQL in the ${sqliFieldLabel} altered the WHERE clause so it evaluated to TRUE, bypassing the password check completely.`
        );
        setBannerContent(
          secStatusEl,
          'ws-status-success',
          '[OK]',
          'Blocked: Generic Error Returned ("Invalid username or password.")',
          exactAccount && !isUserSqli
            ? `Parameterized lookup fetched "${exactAccount.username}" by literal username and compared the password literally, rejecting the SQL payload.`
            : `Parameterized lookup searched literally for username "${userVal}", found 0 matching rows, and denied access.`
        );
        stepItems = [
          { title: '1. Untrusted Input Received', body: `Input in the ${sqliFieldLabel} contains SQL quote, boolean, or comment tokens.` },
          { title: '2. Vulnerable Query Altered', body: 'Concatenation lets the payload close the string literal and force the WHERE condition to TRUE.' },
          { title: '3. Parameterized Defense', body: 'Prepared statement binds parameters as literal data; no SQL syntax is parsed from input.' },
          { title: '4. Security Takeaway', body: 'Always parameterize authentication queries and verify passwords with salted Argon2id, scrypt, or bcrypt hashes.' }
        ];
      } else if (!exactAccount) {
        setBannerContent(
          vulnStatusEl,
          'ws-status-alert',
          '[WARN]',
          'Username Enumeration Leak: "Account not found for ' + userVal + '"',
          'Telling the caller that the username does not exist lets attackers map out which accounts are registered.'
        );
        setBannerContent(
          secStatusEl,
          'ws-status-success',
          '[OK]',
          'Safe Response: "Invalid username or password."',
          'Returns a uniform generic error message so attackers cannot distinguish unknown usernames from wrong passwords.'
        );
        stepItems = [
          { title: '1. Lookup Attempted', body: `Searched isolated mock accounts for username "${userVal}".` },
          { title: '2. Leaky Error (Vulnerable)', body: 'Returning "Account not found" confirms to an attacker whether a target username exists.' },
          { title: '3. Uniform Error (Secure)', body: 'Returning "Invalid username or password." hides account existence.' },
          { title: '4. Security Takeaway', body: 'Combine generic error messages with rate limiting to resist credential stuffing and enumeration.' }
        ];
      } else if (!validPassword) {
        setBannerContent(
          vulnStatusEl,
          'ws-status-alert',
          '[WARN]',
          'Username Enumeration Leak: "Incorrect password for ' + exactAccount.username + '"',
          'This specific message confirms to an attacker that "' + exactAccount.username + '" is a valid account.'
        );
        setBannerContent(
          secStatusEl,
          'ws-status-success',
          '[OK]',
          'Safe Response: "Invalid username or password."',
          'Mock lookup found the account by exact username, demoPassword did not match, and a generic error was returned.'
        );
        stepItems = [
          { title: '1. Account Found', body: `Mock account "${exactAccount.username}" exists in the isolated dataset.` },
          { title: '2. Password Mismatch (Mock Demo)', body: 'Submitted input did not match the mock demoPassword; in production, a salted Argon2id/scrypt/bcrypt digest check fails here.' },
          { title: '3. Enumeration Risk', body: 'Saying "Incorrect password" confirms the username is valid; generic messages prevent that leak.' },
          { title: '4. Storage Protection', body: 'Real servers should store salted Argon2id, scrypt, or bcrypt hashes so leaked tables do not expose passwords.' }
        ];
      } else {
        const isStorageFocus = activeScenarioKey === 'storage';
        setBannerContent(
          vulnStatusEl,
          isStorageFocus ? 'ws-status-alert' : 'ws-status-info',
          isStorageFocus ? '[WARN]' : '[INFO]',
          isStorageFocus ? 'Authenticated, but Password Stored in Plaintext!' : 'Simulated Plaintext Comparison Matched',
          isStorageFocus
            ? `Mock user "${exactAccount.username}" matched, and storing "${exactAccount.demoPassword}" unhashed in plaintext would expose the account if the database leaked.`
            : `Mock user "${exactAccount.username}" (${exactAccount.role}) matched both username and demoPassword in this client-side simulation.`
        );
        setBannerContent(
          secStatusEl,
          'ws-status-success',
          '[OK]',
          'Simulated Parameterized Lookup Matched (Conceptual Salted Hashing)',
          `Found "${exactAccount.username}" via exact parameterized-style lookup. This demo compares demoPassword in JS; real systems verify salted Argon2id, scrypt, or bcrypt hashes in constant time.`
        );
        stepItems = [
          { title: '1. Parameterized Lookup', body: `Fetched mock user "${exactAccount.username}" without string concatenation.` },
          { title: '2. Mock Check vs. Production Hashing', body: 'This demo checks demoPassword directly in JS. Production servers instead derive a digest with Argon2id, scrypt, or bcrypt + a unique salt and compare in constant time.' },
          { title: '3. Why Plaintext Fails', body: 'Plaintext passwords in a leaked dump are immediately usable on this site and any reused accounts.' },
          { title: '4. Security Takeaway', body: 'Use parameterized SQL + strong salted key-derivation functions (Argon2id, scrypt, or bcrypt).' }
        ];
      }

      // 4. Render Step-by-Step Breakdown
      stepsEl.replaceChildren();
      stepItems.forEach((step, idx) => {
        const item = document.createElement('div');
        item.className = 'ws-step-item';

        const num = document.createElement('span');
        num.className = 'ws-step-num';
        num.textContent = String(idx + 1);

        const body = document.createElement('div');
        body.className = 'ws-step-body';

        const title = document.createElement('span');
        title.className = 'ws-step-title';
        title.textContent = step.title;

        const desc = document.createTextNode(step.body);

        body.appendChild(title);
        body.appendChild(desc);
        item.appendChild(num);
        item.appendChild(body);
        stepsEl.appendChild(item);
      });
    }

    function clearStaleScenario() {
      if (activeScenarioKey !== null) {
        activeScenarioKey = null;
        syncScenarioButtons();
      }
    }

    runBtn.addEventListener('click', runInvestigation);
    usernameInput.addEventListener('input', clearStaleScenario);
    passwordInput.addEventListener('input', clearStaleScenario);
    usernameInput.addEventListener('keyup', e => {
      if (e.key === 'Enter') runInvestigation();
    });
    passwordInput.addEventListener('keyup', e => {
      if (e.key === 'Enter') runInvestigation();
    });
    resetBtn.addEventListener('click', () => {
      activeScenarioKey = 'normal';
      usernameInput.value = LOGIN_SCENARIOS.normal.username;
      passwordInput.value = LOGIN_SCENARIOS.normal.password;
      renderCheckQuestions();
      runInvestigation();
    });

    renderStorageTable();
    renderCheckQuestions();
    runInvestigation();
  }

  // ---------------------------------------------------------------------------
  // 9. Expose Module Globally & Auto-Initialize on DOMContentLoaded
  // ---------------------------------------------------------------------------
  window.initWebSecurity = initWebSecurity;

  document.addEventListener('DOMContentLoaded', () => {
    if (document.getElementById('websec-module-content')) {
      initWebSecurity('websec-module-content');
    }
  });

})();
