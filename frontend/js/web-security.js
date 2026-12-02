/**
 * ==============================================================================
 * CYBERLAB — Web Security Playground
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
            <span>🛡️</span> Web Security Playground
          </h1>
          <span class="ws-badge ws-badge-simulated">Interactive Simulation</span>
        </div>
        <p class="ws-subtitle">
          Explore two of the most critical web application vulnerabilities:
          <strong>SQL Injection (SQLi)</strong> and <strong>Cross-Site Scripting (XSS)</strong>.
          Compare vulnerable patterns against secure defensive coding techniques in a safe, controlled environment.
        </p>
      </header>

      <!-- Navigation Tabs -->
      <nav class="ws-nav-tabs" aria-label="Web Security Modules">
        <button class="ws-tab-btn active" data-ws-tab="sqli">
          <span>💉</span> 1. SQL Injection (SQLi)
        </button>
        <button class="ws-tab-btn" data-ws-tab="xss">
          <span>⚡</span> 2. Cross-Site Scripting (XSS)
        </button>
      </nav>

      <!-- TAB 1: SQL Injection Section -->
      <section id="ws-tab-sqli" class="ws-section active" aria-labelledby="sqli-heading">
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
              <span>▶</span> Run Simulation
            </button>
            <button id="ws-sqli-reset-btn" class="ws-btn ws-btn-secondary">
              <span>↺</span> Reset to 'alice'
            </button>
          </div>
        </div>

        <!-- Comparison Grids -->
        <div class="ws-grid-2col">
          <!-- Vulnerable Column -->
          <div class="ws-card">
            <div class="ws-card-header">
              <h3 class="ws-card-title" style="font-size: 1.05rem;">❌ Vulnerable Approach</h3>
              <span class="ws-badge" style="color: #ff7b72; border-color: rgba(248,81,73,0.3);">String Concatenation</span>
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

            <div id="ws-sqli-vulnerable-status" class="ws-status-banner"></div>
          </div>

          <!-- Secure Column -->
          <div class="ws-card">
            <div class="ws-card-header">
              <h3 class="ws-card-title" style="font-size: 1.05rem;">✅ Secure Approach</h3>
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

            <div id="ws-sqli-secure-status" class="ws-status-banner"></div>
          </div>
        </div>

        <!-- Educational Explanation Card -->
        <div class="ws-explanation-box">
          <h4 class="ws-explanation-title">💡 Why Parameterized Queries Stop SQL Injection</h4>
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
      <section id="ws-tab-xss" class="ws-section" aria-labelledby="xss-heading">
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
              <span>▶</span> Evaluate Input
            </button>
            <button id="ws-xss-reset-btn" class="ws-btn ws-btn-secondary">
              <span>↺</span> Reset to Normal Text
            </button>
          </div>
        </div>

        <!-- Comparison Grids -->
        <div class="ws-grid-2col">
          <!-- Unsafe Pattern (Code Snippet Only) -->
          <div class="ws-card">
            <div class="ws-card-header">
              <h3 class="ws-card-title" style="font-size: 1.05rem;">❌ Unsafe Pattern: innerHTML Assignment</h3>
              <span class="ws-badge" style="color: #ff7b72; border-color: rgba(248,81,73,0.3);">Vulnerable Pattern</span>
            </div>

            <div class="ws-code-panel">
              <div class="ws-code-panel-label label-vulnerable">Vulnerable Code Snippet (Non-Executable Code View)</div>
              <pre class="ws-code-pre" id="ws-xss-unsafe-code-view"></pre>
            </div>

            <div class="ws-status-banner ws-status-alert">
              <span>⚠️</span>
              <div>
                <strong>Why this is dangerous:</strong>
                <p style="margin: 0.35rem 0 0 0; font-size: 0.84rem;">
                  Passing unescaped input to <code>innerHTML</code> causes the browser's HTML parser to interpret characters like
                  <code>&lt;</code> and <code>&gt;</code> as new markup, executing script tags or inline event handlers like <code>onerror</code>.
                </p>
              </div>
            </div>

            <div id="ws-xss-analysis-banner" style="margin-top: 1rem;"></div>
          </div>

          <!-- Safe Live Preview -->
          <div class="ws-card">
            <div class="ws-card-header">
              <h3 class="ws-card-title" style="font-size: 1.05rem;">✅ Safe Live Preview: textContent Rendering</h3>
              <span class="ws-badge ws-badge-secure">Guaranteed Safe</span>
            </div>

            <div class="ws-code-panel">
              <div class="ws-code-panel-label label-secure">Secure Code Pattern</div>
              <pre class="ws-code-pre">// Safe DOM property — assigns data as pure text, NEVER as markup:
<span class="ws-code-literal">element</span>.<span class="ws-code-keyword">textContent</span> = userInput;</pre>
            </div>

            <div class="ws-code-panel-label label-neutral" style="margin-bottom: 0.4rem;">
              Live Browser Output (Rendered via textContent):
            </div>
            <!-- The preview element: MUST only be populated via .textContent -->
            <div id="ws-xss-live-preview" class="ws-preview-box"></div>

            <div class="ws-status-banner ws-status-success">
              <span>🛡️</span>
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
          <h4 class="ws-explanation-title">🔤 HTML Entity Escaping (Contextual Encoding)</h4>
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
    `;
  }

  // ---------------------------------------------------------------------------
  // 6. Tab Navigation Logic
  // ---------------------------------------------------------------------------
  /**
   * Switches between the SQL Injection and XSS views.
   */
  function setupTabNavigation(container) {
    const tabButtons = container.querySelectorAll('.ws-tab-btn');
    const sections = {
      sqli: container.querySelector('#ws-tab-sqli'),
      xss: container.querySelector('#ws-tab-xss')
    };

    tabButtons.forEach(btn => {
      btn.addEventListener('click', () => {
        const targetTab = btn.dataset.wsTab;

        // Toggle button active state
        tabButtons.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');

        // Toggle section visibility
        Object.keys(sections).forEach(key => {
          if (sections[key]) {
            if (key === targetTab) {
              sections[key].classList.add('active');
            } else {
              sections[key].classList.remove('active');
            }
          }
        });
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
      const normalized = rawInput.toLowerCase();
      const isSimulatedBypass =
        normalized.includes("' or '1'='1") ||
        normalized.includes("' or 1=1") ||
        normalized.includes("' or 'a'='a") ||
        normalized.includes("admin' --") ||
        normalized.includes("admin' #") ||
        normalized.includes("' union ");

      // 3. Render Simulated Vulnerable Results
      vulnerableTbody.innerHTML = '';
      if (isSimulatedBypass) {
        // In a vulnerable query, an injection bypass causes all records to be returned
        MOCK_USERS.forEach(user => {
          vulnerableTbody.appendChild(createTableRow(user));
        });

        vulnerableStatus.className = 'ws-status-banner ws-status-alert';
        vulnerableStatus.innerHTML = `
          <span>🚨</span>
          <div>
            <strong>[Simulated Vulnerability Triggered]</strong>
            <p style="margin: 0.25rem 0 0 0;">
              The input modified the query logic! The clause evaluated to TRUE, returning
              <strong>${MOCK_USERS.length} user records</strong> including administrator data.
            </p>
          </div>
        `;
      } else {
        // Normal string search match
        const matched = MOCK_USERS.filter(u => u.username.toLowerCase() === rawInput.trim().toLowerCase());
        if (matched.length > 0) {
          matched.forEach(user => vulnerableTbody.appendChild(createTableRow(user)));
          vulnerableStatus.className = 'ws-status-banner ws-status-info';
          vulnerableStatus.innerHTML = `
            <span>ℹ️</span>
            <div>
              <strong>Normal Search Result:</strong>
              <p style="margin: 0.25rem 0 0 0;">Matched ${matched.length} user record for "${escapeHtml(rawInput)}".</p>
            </div>
          `;
        } else {
          vulnerableTbody.innerHTML = '<tr><td colspan="4" style="text-align: center; color: #8b949e;">No matching records found.</td></tr>';
          vulnerableStatus.className = 'ws-status-banner ws-status-info';
          vulnerableStatus.innerHTML = `
            <span>ℹ️</span>
            <div>
              <strong>No Match:</strong>
              <p style="margin: 0.25rem 0 0 0;">No user named "${escapeHtml(rawInput)}" exists.</p>
            </div>
          `;
        }
      }

      // 4. Render Secure Parameterized Query Results
      secureParamEl.textContent = `Parameter value: ${JSON.stringify(rawInput)} (Type: string)`;

      secureTbody.innerHTML = '';
      // A parameterized query checks EXACT equality against the literal string:
      const secureMatched = MOCK_USERS.filter(u => u.username === rawInput);

      if (secureMatched.length > 0) {
        secureMatched.forEach(user => secureTbody.appendChild(createTableRow(user)));
        secureStatus.className = 'ws-status-banner ws-status-success';
        secureStatus.innerHTML = `
          <span>✅</span>
          <div>
            <strong>Safe Match:</strong>
            <p style="margin: 0.25rem 0 0 0;">
              Matched literal username "${escapeHtml(rawInput)}". Query compiled safely without syntax changes.
            </p>
          </div>
        `;
      } else {
        secureTbody.innerHTML = '<tr><td colspan="4" style="text-align: center; color: #8b949e;">No records matched this literal value.</td></tr>';
        secureStatus.className = 'ws-status-banner ws-status-success';
        secureStatus.innerHTML = `
          <span>✅</span>
          <div>
            <strong>Injection Blocked by Design:</strong>
            <p style="margin: 0.25rem 0 0 0;">
              The database searched literally for a username matching the entire string
              <code>${escapeHtml(rawInput)}</code>. Since no user has that exact name, 0 rows returned.
            </p>
          </div>
        `;
      }
    }

    // Helper: Create safe table row
    function createTableRow(user) {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${user.id}</td>
        <td><strong>${escapeHtml(user.username)}</strong></td>
        <td>${escapeHtml(user.role)}</td>
        <td>${escapeHtml(user.email)}</td>
      `;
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
        livePreview.innerHTML = '<span class="ws-preview-empty">(Input is empty. Type something above to see live preview.)</span>';
      } else {
        livePreview.textContent = rawInput;
      }

      // 3. Show the safely escaped HTML representation
      escapedOutput.textContent = escapeHtml(rawInput);

      // 4. Educational Analysis of the Input
      const hasScriptTag = /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi.test(rawInput);
      const hasHtmlTag = /<[a-z][\s\S]*>/i.test(rawInput);
      const hasEventHandler = /\bon\w+\s*=/i.test(rawInput);

      if (hasScriptTag || hasEventHandler) {
        analysisBanner.innerHTML = `
          <div class="ws-status-banner ws-status-alert">
            <span>🚨</span>
            <div>
              <strong>Dangerous Payload Detected:</strong>
              <p style="margin: 0.25rem 0 0 0; font-size: 0.85rem;">
                This input contains executable tags or event handlers (${hasScriptTag ? '&lt;script&gt; tag' : ''} ${hasEventHandler ? 'inline event handler' : ''}).
                If passed to <code>innerHTML</code> on an unsecured website, this would run arbitrary code in the user's browser.
              </p>
            </div>
          </div>
        `;
      } else if (hasHtmlTag) {
        analysisBanner.innerHTML = `
          <div class="ws-status-banner ws-status-info" style="border-color: rgba(210,153,34,0.4); background: rgba(210,153,34,0.12); color: #e3b341;">
            <span>⚠️</span>
            <div>
              <strong>HTML Markup Detected:</strong>
              <p style="margin: 0.25rem 0 0 0; font-size: 0.85rem;">
                Input contains HTML tags. While not necessarily a malicious script, injecting raw HTML can alter page layout (HTML injection) or lead to defacement.
              </p>
            </div>
          </div>
        `;
      } else {
        analysisBanner.innerHTML = `
          <div class="ws-status-banner ws-status-success">
            <span>✅</span>
            <div>
              <strong>Harmless Plain Text:</strong>
              <p style="margin: 0.25rem 0 0 0; font-size: 0.85rem;">
                This input does not contain HTML tags or event attributes.
              </p>
            </div>
          </div>
        `;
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
  // 9. Expose Module Globally & Auto-Initialize on DOMContentLoaded
  // ---------------------------------------------------------------------------
  window.initWebSecurity = initWebSecurity;

  document.addEventListener('DOMContentLoaded', () => {
    if (document.getElementById('websec-module-content')) {
      initWebSecurity('websec-module-content');
    }
  });

})();
