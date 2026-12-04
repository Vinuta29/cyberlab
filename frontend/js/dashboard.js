/**
 * CYBERLAB — Dashboard & Reusable Quiz System (Member 1)
 *
 * Handles:
 * 1. Fetching and rendering module progress from GET /api/progress
 * 2. Marking modules complete via PUT /api/progress/:moduleId/complete
 * 3. Reusable quiz engine for all 3 modules (GET /api/quizzes/:moduleId, POST /api/quizzes/:moduleId/attempts)
 *
 * Security note: All dynamic text from the backend is inserted using
 * textContent (never innerHTML) to prevent DOM-based XSS.
 */

// Static UI metadata for the 3 CYBERLAB modules (matches backend VALID_MODULES)
const MODULE_META = {
    'cryptography': {
        title: 'Cryptography',
        iconType: 'lock',
        description: 'Caesar ciphers, symmetric encryption, and SHA-256 hashing.',
        totalQuestions: 3
    },
    'web-security': {
        title: 'Web Security',
        iconType: 'shield',
        description: 'SQL Injection, parameterized queries, and Reflected XSS.',
        totalQuestions: 3
    },
    'networking': {
        title: 'Networking',
        iconType: 'network',
        description: 'IPv4 & ports, DNS resolution, HTTP, TCP handshake, and UDP.',
        totalQuestions: 4
    }
};

/**
 * Create a crisp inline SVG icon without innerHTML.
 */
function createSvgIcon(type) {
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('width', '18');
    svg.setAttribute('height', '18');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.8');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');

    const addPath = (d) => {
        const p = document.createElementNS(NS, 'path');
        p.setAttribute('d', d);
        svg.appendChild(p);
    };

    if (type === 'lock') {
        const rect = document.createElementNS(NS, 'rect');
        rect.setAttribute('x', '3');
        rect.setAttribute('y', '11');
        rect.setAttribute('width', '18');
        rect.setAttribute('height', '11');
        rect.setAttribute('rx', '2');
        svg.appendChild(rect);
        addPath('M7 11V7a5 5 0 0 1 10 0v4');
    } else if (type === 'shield') {
        addPath('M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z');
    } else {
        const c1 = document.createElementNS(NS, 'circle');
        c1.setAttribute('cx', '12');
        c1.setAttribute('cy', '12');
        c1.setAttribute('r', '9');
        svg.appendChild(c1);
        addPath('M3 12h18');
        addPath('M12 3a14 14 0 0 1 0 18');
        addPath('M12 3a14 14 0 0 0 0 18');
    }

    return svg;
}

// State for the active reusable quiz modal
const quizState = {
    moduleId: null,
    title: '',
    questions: [],
    currentIndex: 0,
    answers: new Map(), // questionId -> selectedIndex
    isSubmitting: false
};

// Guard against rapid double-clicks on "Mark Complete"
const inFlightCompleteModules = new Set();

// Store element that opened the modal so focus can be restored on close
let lastQuizTriggerEl = null;

// Student authentication state
const authState = {
    student: null,
    mode: 'login',
    isSubmitting: false,
    lastTriggerEl: null
};

/**
 * Helper to create a DOM element with optional className and textContent.
 */
function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
}

/**
 * Safely extract an error message from a failed fetch Response.
 */
async function readApiError(response) {
    try {
        const errData = await response.json();
        if (errData && typeof errData.error === 'string') {
            return `${errData.error} (HTTP ${response.status})`;
        }
    } catch (_) {
        // Response body was not JSON
    }
    return `Server returned HTTP ${response.status}`;
}

/**
 * Fetch current authenticated student from GET /api/auth/me and update header UI.
 */
async function syncAuthSession() {
    const prevStudentId = authState.student ? authState.student.id : null;
    try {
        const response = await fetch('/api/auth/me');
        if (response.status === 401) {
            authState.student = null;
            if (prevStudentId !== null && typeof resetMissionState === 'function') {
                resetMissionState();
            }
            renderAuthHeader();
            return null;
        }
        if (!response.ok) {
            renderAuthHeader();
            return authState.student;
        }
        const data = await response.json();
        authState.student = data && data.authenticated ? (data.student || null) : null;
    } catch (_) {
        renderAuthHeader();
        return authState.student;
    }

    const nextStudentId = authState.student ? authState.student.id : null;
    if (prevStudentId !== nextStudentId && typeof resetMissionState === 'function') {
        resetMissionState();
    }
    renderAuthHeader();
    return authState.student;
}

/**
 * Render Sign In / Register or Student Pill + Sign Out in header.
 */
function renderAuthHeader() {
    const container = document.getElementById('auth-header-controls');
    if (!container) return;
    container.replaceChildren();

    if (authState.student) {
        const pill = createEl('span', 'auth-user-pill');
        pill.title = authState.student.email;
        pill.textContent = authState.student.name;
        container.appendChild(pill);

        const logoutBtn = createEl('button', 'btn-secondary btn-sm', 'Sign Out');
        logoutBtn.type = 'button';
        logoutBtn.addEventListener('click', logoutStudent);
        container.appendChild(logoutBtn);
    } else {
        const loginBtn = createEl('button', 'btn-secondary btn-sm', 'Sign In');
        loginBtn.type = 'button';
        loginBtn.addEventListener('click', () => openAuthModal('login'));
        container.appendChild(loginBtn);

        const regBtn = createEl('button', 'btn-primary btn-sm', 'Register');
        regBtn.type = 'button';
        regBtn.addEventListener('click', () => openAuthModal('register'));
        container.appendChild(regBtn);
    }
}

/**
 * Open the Sign In / Create Account modal.
 */
function openAuthModal(mode = 'login') {
    const overlay = document.getElementById('auth-modal-overlay');
    const closeBtn = document.getElementById('auth-close-btn');
    const errEl = document.getElementById('auth-error-banner');
    const form = document.getElementById('auth-form');
    if (!overlay) return;

    authState.lastTriggerEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (form) form.reset();
    if (errEl) {
        errEl.style.display = 'none';
        errEl.textContent = '';
    }

    setAuthMode(mode);
    overlay.style.display = 'flex';
    document.body.classList.add('modal-open');

    const focusTarget = mode === 'register'
        ? document.getElementById('auth-name')
        : document.getElementById('auth-email');
    if (focusTarget) focusTarget.focus();
    else if (closeBtn) closeBtn.focus();
}

/**
 * Close the Auth modal and restore keyboard focus.
 */
function closeAuthModal() {
    const overlay = document.getElementById('auth-modal-overlay');
    if (overlay) overlay.style.display = 'none';
    document.body.classList.remove('modal-open');
    if (authState.lastTriggerEl && typeof authState.lastTriggerEl.focus === 'function') {
        authState.lastTriggerEl.focus();
        authState.lastTriggerEl = null;
    }
}

/**
 * Toggle between Sign In and Create Account modes.
 */
function setAuthMode(mode) {
    authState.mode = mode === 'register' ? 'register' : 'login';
    const isReg = authState.mode === 'register';

    const titleEl = document.getElementById('auth-modal-title');
    const nameGroup = document.getElementById('auth-name-group');
    const passwordInput = document.getElementById('auth-password');
    const submitBtn = document.getElementById('auth-submit-btn');
    const loginTab = document.getElementById('auth-tab-login');
    const regTab = document.getElementById('auth-tab-register');
    const errEl = document.getElementById('auth-error-banner');

    if (titleEl) titleEl.textContent = isReg ? 'Create Student Account' : 'Sign In to CYBERLAB';
    if (nameGroup) nameGroup.style.display = isReg ? 'flex' : 'none';
    if (passwordInput) passwordInput.setAttribute('autocomplete', isReg ? 'new-password' : 'current-password');
    if (submitBtn) submitBtn.textContent = isReg ? 'Create Account' : 'Sign In';

    if (loginTab) {
        loginTab.classList.toggle('active', !isReg);
        loginTab.setAttribute('aria-pressed', String(!isReg));
    }
    if (regTab) {
        regTab.classList.toggle('active', isReg);
        regTab.setAttribute('aria-pressed', String(isReg));
    }
    if (errEl) {
        errEl.style.display = 'none';
        errEl.textContent = '';
    }
}

/**
 * Handle Sign In / Register form submission.
 */
async function submitAuthForm(event) {
    event.preventDefault();
    if (authState.isSubmitting) return;

    const nameEl = document.getElementById('auth-name');
    const emailEl = document.getElementById('auth-email');
    const passEl = document.getElementById('auth-password');
    const errEl = document.getElementById('auth-error-banner');
    const submitBtn = document.getElementById('auth-submit-btn');

    const isReg = authState.mode === 'register';
    const name = nameEl ? nameEl.value.trim() : '';
    const email = emailEl ? emailEl.value.trim() : '';
    const password = passEl ? passEl.value : '';

    const showErr = (msg) => {
        if (errEl) {
            errEl.style.display = 'block';
            errEl.textContent = msg;
        }
    };

    if (isReg && name.length < 2) {
        showErr('Please enter your full name (at least 2 characters).');
        return;
    }
    if (!email || !email.includes('@')) {
        showErr('Please enter a valid email address.');
        return;
    }
    if (password.length < 6) {
        showErr('Password must be at least 6 characters.');
        return;
    }

    authState.isSubmitting = true;
    if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = isReg ? 'Creating Account...' : 'Signing In...';
    }

    try {
        const endpoint = isReg ? '/api/auth/register' : '/api/auth/login';
        const body = isReg ? { name, email, password } : { email, password };

        const response = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        });

        if (!response.ok) {
            throw new Error(await readApiError(response));
        }

        const data = await response.json();
        authState.student = data.student || null;
        resetMissionState();
        renderAuthHeader();
        closeAuthModal();
        await loadDashboardProgress({ skipAuthSync: true });
    } catch (err) {
        showErr(err instanceof TypeError
            ? 'Network error: unable to reach the CYBERLAB server.'
            : (err.message || 'Authentication failed.'));
    } finally {
        authState.isSubmitting = false;
        if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.textContent = isReg ? 'Create Account' : 'Sign In';
        }
    }
}

/**
 * Sign out current student via POST /api/auth/logout.
 */
async function logoutStudent() {
    try {
        await fetch('/api/auth/logout', { method: 'POST' });
    } catch (_) {
        // Clear local state regardless
    }
    authState.student = null;
    resetMissionState();
    renderAuthHeader();
    await loadDashboardProgress({ skipAuthSync: true });
}

/**
 * Fetch progress from backend and render the dashboard status bar + module cards.
 */
async function loadDashboardProgress(options = {}) {
    const cardsContainer = document.getElementById('dashboard-progress-cards');
    const statusBar = document.getElementById('dashboard-status-bar');
    if (!cardsContainer) return;

    if (!options.skipAuthSync) {
        await syncAuthSession();
    }

    try {
        const response = await fetch('/api/progress');
        const insightsGrid = document.getElementById('dashboard-insights-grid');
        if (response.status === 401) {
            if (authState.student !== null) {
                authState.student = null;
                if (typeof resetMissionState === 'function') {
                    resetMissionState();
                }
                renderAuthHeader();
            }
            cardsContainer.replaceChildren();
            if (insightsGrid) insightsGrid.style.display = 'none';
            if (statusBar) {
                statusBar.replaceChildren(buildStatPill('Session', 'Guest Mode', ''));
            }
            const guestCard = createEl('div', 'card dashboard-guest-card');
            guestCard.appendChild(createEl('h3', 'card-title', 'Sign In to Track Your Progress'));
            guestCard.appendChild(createEl('p', 'text-secondary', 'Create a student account or sign in to save your module completion and server-graded quiz scores. You can still explore all interactive labs freely.'));

            const btnRow = createEl('div', 'module-card-actions');
            btnRow.style.marginTop = '1rem';
            const signInBtn = createEl('button', 'btn-primary', 'Sign In');
            signInBtn.type = 'button';
            signInBtn.addEventListener('click', () => openAuthModal('login'));
            const regBtn = createEl('button', 'btn-secondary', 'Create Account');
            regBtn.type = 'button';
            regBtn.addEventListener('click', () => openAuthModal('register'));
            btnRow.appendChild(signInBtn);
            btnRow.appendChild(regBtn);
            guestCard.appendChild(btnRow);

            cardsContainer.appendChild(guestCard);
            return;
        }
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }

        const data = await response.json();
        const progressList = Array.isArray(data.progress) ? data.progress : [];

        // Clear loading skeletons
        cardsContainer.replaceChildren();
        if (statusBar) statusBar.replaceChildren();

        if (progressList.length === 0) {
            if (insightsGrid) insightsGrid.style.display = 'none';
            const emptyCard = createEl('div', 'card');
            emptyCard.appendChild(createEl('h3', 'card-title', 'No Modules Found'));
            emptyCard.appendChild(createEl('p', 'text-secondary', 'No learning modules were returned by the server.'));
            cardsContainer.appendChild(emptyCard);
            return;
        }

        // Compute overall summary stats
        const completedCount = progressList.filter(p => p.completed).length;
        const totalAttempts = progressList.reduce((sum, p) => sum + (p.attemptsCount || 0), 0);
        const totalQuestions = progressList.reduce((sum, p) => {
            const meta = MODULE_META[p.moduleId];
            return sum + (meta ? meta.totalQuestions : 3);
        }, 0);
        const totalBestScore = progressList.reduce((sum, p) => sum + (p.bestScore || 0), 0);
        const overallMasteryPct = totalQuestions > 0 ? Math.round((totalBestScore / totalQuestions) * 100) : 0;

        if (statusBar) {
            statusBar.appendChild(buildStatPill('Overall Mastery', `${overallMasteryPct}%`, 'stat-cyan'));
            statusBar.appendChild(buildStatPill('Modules Completed', `${completedCount} / ${progressList.length}`, 'stat-green'));
            statusBar.appendChild(buildStatPill('Total Quiz Attempts', `${totalAttempts}`, ''));
        }

        // Render each module card
        progressList.forEach(item => {
            cardsContainer.appendChild(buildModuleCard(item));
        });

        // Render Recommended Next Step + Real Recent Activity
        renderDashboardInsights(progressList);

    } catch (err) {
        console.error('Failed to load dashboard progress:', err);
        const insightsGrid = document.getElementById('dashboard-insights-grid');
        if (insightsGrid) insightsGrid.style.display = 'none';
        cardsContainer.replaceChildren();
        if (statusBar) {
            statusBar.replaceChildren(buildStatPill('Server Status', 'OFFLINE', ''));
        }

        const errCard = createEl('div', 'card dashboard-error-card');
        errCard.appendChild(createEl('h3', 'card-title', 'Unable to Load Progress'));
        errCard.appendChild(createEl('p', 'text-secondary', 'Could not reach /api/progress. Make sure the Express server is running on port 3000.'));

        const retryBtn = createEl('button', 'btn-primary', 'Retry');
        retryBtn.style.marginTop = '1rem';
        retryBtn.addEventListener('click', loadDashboardProgress);
        errCard.appendChild(retryBtn);

        cardsContainer.appendChild(errCard);
    }
}

/**
 * Build a summary stat pill for the welcome banner.
 */
function buildStatPill(label, value, accentClass) {
    const pill = createEl('div', 'dashboard-stat-pill');
    pill.appendChild(createEl('span', 'stat-label', label));
    pill.appendChild(createEl('span', `stat-value ${accentClass || ''}`, value));
    return pill;
}

/**
 * Build a single module progress card using safe DOM methods.
 */
function buildModuleCard(item) {
    const meta = MODULE_META[item.moduleId] || {
        title: item.moduleId,
        iconType: 'network',
        description: 'Interactive cybersecurity module.',
        totalQuestions: 3
    };

    const card = createEl('div', 'card dashboard-module-card');

    // Header row: SVG icon + title + completion status pill
    const header = createEl('div', 'panel-header');
    const titleWrap = createEl('div', 'module-title-wrap');
    const iconBox = createEl('span', 'module-icon-badge');
    iconBox.appendChild(createSvgIcon(meta.iconType));
    titleWrap.appendChild(iconBox);
    titleWrap.appendChild(createEl('h3', 'card-title', meta.title));
    header.appendChild(titleWrap);

    let badgeText = 'NOT STARTED';
    let badgeClass = 'badge-private';
    if (item.completed) {
        badgeText = 'COMPLETED';
        badgeClass = 'badge-secure';
    } else if (item.attemptsCount > 0) {
        badgeText = 'IN PROGRESS';
        badgeClass = 'badge-loopback';
    }
    header.appendChild(createEl('span', `card-badge ${badgeClass}`, badgeText));
    card.appendChild(header);

    // Description
    card.appendChild(createEl('p', 'module-card-desc', meta.description));

    // Progress bar (strictly reflects quiz mastery: never 100% when bestScore is 0)
    const maxScore = meta.totalQuestions || 1;
    const scorePct = Math.min(100, Math.round(((item.bestScore || 0) / maxScore) * 100));

    const progressWrap = createEl('div', 'module-progress-wrap');
    const progressLabelRow = createEl('div', 'module-progress-labels');
    progressLabelRow.appendChild(createEl('span', '', 'Quiz Mastery'));
    progressLabelRow.appendChild(createEl('span', 'module-progress-pct', `${scorePct}%`));
    progressWrap.appendChild(progressLabelRow);

    const track = createEl('div', 'module-progress-track');
    const fill = createEl('div', `module-progress-fill ${scorePct === 100 ? 'fill-complete' : ''}`);
    fill.style.width = `${scorePct}%`;
    track.appendChild(fill);
    progressWrap.appendChild(track);
    card.appendChild(progressWrap);

    // Metrics row
    const metrics = createEl('div', 'module-metrics-row');
    const attemptsBox = createEl('div', 'module-metric');
    attemptsBox.appendChild(createEl('span', 'metric-label', 'Attempts'));
    attemptsBox.appendChild(createEl('strong', 'metric-val metric-cyan', item.attemptsCount || 0));

    const scoreBox = createEl('div', 'module-metric');
    scoreBox.appendChild(createEl('span', 'metric-label', 'Best Score'));
    scoreBox.appendChild(createEl('strong', 'metric-val metric-green', `${item.bestScore || 0} / ${maxScore}`));

    metrics.appendChild(attemptsBox);
    metrics.appendChild(scoreBox);
    card.appendChild(metrics);

    // Action buttons: Primary ("Launch Lab") vs Secondary ("Take Quiz")
    const actions = createEl('div', 'module-card-actions');

    const openBtn = createEl('button', 'btn-primary', 'Launch Lab');
    openBtn.type = 'button';
    openBtn.addEventListener('click', () => navigateTo(item.moduleId));
    actions.appendChild(openBtn);

    const quizBtn = createEl('button', 'btn-secondary', 'Take Quiz');
    quizBtn.type = 'button';
    quizBtn.addEventListener('click', () => startDashboardQuiz(item.moduleId, `${meta.title} Quiz`));
    actions.appendChild(quizBtn);

    if (!item.completed) {
        const completeBtn = createEl('button', 'btn-ghost', 'Mark Complete');
        completeBtn.type = 'button';
        completeBtn.addEventListener('click', () => markModuleComplete(item.moduleId, completeBtn));
        actions.appendChild(completeBtn);
    }

    card.appendChild(actions);
    return card;
}

/**
 * Mark a module as completed via PUT /api/progress/:moduleId/complete
 * Includes an in-flight guard against rapid double-clicks.
 */
async function markModuleComplete(moduleId, buttonEl) {
    if (inFlightCompleteModules.has(moduleId)) return;
    inFlightCompleteModules.add(moduleId);

    if (buttonEl) {
        buttonEl.disabled = true;
        buttonEl.textContent = 'Saving...';
    }

    try {
        const response = await fetch(`/api/progress/${encodeURIComponent(moduleId)}/complete`, {
            method: 'PUT'
        });
        if (!response.ok) {
            throw new Error(await readApiError(response));
        }
        await loadDashboardProgress();
    } catch (err) {
        console.error('Failed to mark module complete:', err);
        if (buttonEl) {
            buttonEl.disabled = false;
            buttonEl.textContent = 'Retry Complete';
            buttonEl.title = err.message || 'Failed to save completion';
        }
    } finally {
        inFlightCompleteModules.delete(moduleId);
    }
}

// ============================================================================
// UNIFIED REUSABLE QUIZ MODAL SYSTEM
// ============================================================================

/**
 * Open the unified quiz modal and fetch questions for the given moduleId.
 * Works identically whether launched from Dashboard or from inside any module.
 */
async function startDashboardQuiz(moduleId, title) {
    const panel = document.getElementById('dashboard-quiz-panel');
    const titleEl = document.getElementById('quiz-panel-title');
    const progressHeader = document.getElementById('quiz-progress-header');
    const bodyEl = document.getElementById('dashboard-quiz-body');
    const navEl = document.getElementById('dashboard-quiz-nav');
    const submitEl = document.getElementById('dashboard-quiz-submit');
    const resultEl = document.getElementById('dashboard-quiz-result');
    const closeBtn = document.getElementById('quiz-close-btn');

    if (!panel || !bodyEl) return;

    lastQuizTriggerEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const meta = MODULE_META[moduleId];
    const resolvedTitle = title || (meta ? `${meta.title} Quiz` : 'Module Quiz');

    // Reset state
    quizState.moduleId = moduleId;
    quizState.title = resolvedTitle;
    quizState.questions = [];
    quizState.currentIndex = 0;
    quizState.answers = new Map();
    quizState.isSubmitting = false;

    if (titleEl) titleEl.textContent = resolvedTitle;

    panel.style.display = 'flex';
    document.body.classList.add('modal-open');
    if (progressHeader) progressHeader.style.display = 'none';
    if (navEl) navEl.style.display = 'none';
    if (submitEl) submitEl.style.display = 'none';
    if (resultEl) {
        resultEl.style.display = 'none';
        resultEl.className = 'quiz-score-banner';
        resultEl.replaceChildren();
    }

    bodyEl.replaceChildren(createEl('p', 'quiz-loading-msg', 'Loading questions from server...'));
    if (closeBtn) closeBtn.focus();

    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
        renderQuizLoadError(bodyEl, 'You appear to be offline. Check your connection and retry.', moduleId, resolvedTitle);
        return;
    }

    try {
        const response = await fetch(`/api/quizzes/${encodeURIComponent(moduleId)}`);
        if (!response.ok) {
            throw new Error(await readApiError(response));
        }

        const data = await response.json();
        const questions = Array.isArray(data.questions) ? data.questions : [];

        if (questions.length === 0) {
            const emptyBox = createEl('div', 'quiz-empty-state');
            emptyBox.appendChild(createEl('p', 'quiz-loading-msg', 'No quiz questions are available for this module yet.'));
            bodyEl.replaceChildren(emptyBox);
            return;
        }

        quizState.questions = questions;
        renderCurrentQuestion();
    } catch (err) {
        console.error('Failed to load quiz:', err);
        const msg = err instanceof TypeError
            ? 'Network error: could not reach the CYBERLAB server on port 3000.'
            : (err.message || 'Failed to load quiz questions from server.');
        renderQuizLoadError(bodyEl, msg, moduleId, resolvedTitle);
    }
}

/**
 * Render an inline quiz load error with a Retry button (no innerHTML).
 */
function renderQuizLoadError(container, message, moduleId, title) {
    container.replaceChildren();
    const wrap = createEl('div', 'quiz-error-state');
    wrap.appendChild(createEl('p', 'quiz-error-msg', message));

    const retryBtn = createEl('button', 'btn-primary', 'Retry Loading Quiz');
    retryBtn.type = 'button';
    retryBtn.addEventListener('click', () => startDashboardQuiz(moduleId, title));
    wrap.appendChild(retryBtn);

    container.appendChild(wrap);
}

/**
 * Close the unified quiz modal.
 */
function closeQuizPanel() {
    const panel = document.getElementById('dashboard-quiz-panel');
    if (panel) panel.style.display = 'none';
    document.body.classList.remove('modal-open');
    if (lastQuizTriggerEl && typeof lastQuizTriggerEl.focus === 'function') {
        lastQuizTriggerEl.focus();
        lastQuizTriggerEl = null;
    }
}

/**
 * Render clickable question step pills and live "X / Y answered" indicator.
 */
function renderQuizStepPills() {
    const headerEl = document.getElementById('quiz-progress-header');
    const pillsEl = document.getElementById('quiz-step-pills');
    const indicatorEl = document.getElementById('quiz-answered-indicator');

    if (!headerEl || !pillsEl || quizState.questions.length === 0) return;

    headerEl.style.display = 'flex';
    pillsEl.replaceChildren();

    const total = quizState.questions.length;
    quizState.questions.forEach((q, idx) => {
        const pill = createEl('button', 'quiz-step-pill', String(idx + 1));
        pill.type = 'button';
        pill.setAttribute('aria-label', `Jump to question ${idx + 1}`);

        if (idx === quizState.currentIndex) {
            pill.classList.add('step-current');
            pill.setAttribute('aria-current', 'step');
        }
        if (quizState.answers.has(q.id)) {
            pill.classList.add('step-answered');
        }

        pill.addEventListener('click', () => {
            quizState.currentIndex = idx;
            renderCurrentQuestion();
        });

        pillsEl.appendChild(pill);
    });

    if (indicatorEl) {
        indicatorEl.textContent = `${quizState.answers.size} / ${total} answered`;
    }
}

/**
 * Render the current question (one at a time) into #dashboard-quiz-body.
 */
function renderCurrentQuestion() {
    const bodyEl = document.getElementById('dashboard-quiz-body');
    const navEl = document.getElementById('dashboard-quiz-nav');
    const counterEl = document.getElementById('quiz-counter-display');
    const prevBtn = document.getElementById('quiz-btn-prev');
    const nextBtn = document.getElementById('quiz-btn-next');

    if (!bodyEl || quizState.questions.length === 0) return;

    const total = quizState.questions.length;
    const idx = quizState.currentIndex;
    const q = quizState.questions[idx];
    const selectedIdx = quizState.answers.get(q.id);

    bodyEl.replaceChildren();

    const card = createEl('div', 'quiz-question-card');
    card.appendChild(createEl('div', 'quiz-question-text', `${idx + 1}. ${q.question}`));

    const optionsList = createEl('div', 'quiz-options');
    (q.options || []).forEach((optText, optIndex) => {
        const label = createEl('label', 'quiz-option-label');
        if (selectedIdx === optIndex) {
            label.classList.add('quiz-option-selected');
        }

        const radio = document.createElement('input');
        radio.type = 'radio';
        radio.name = `dash-quiz-${q.id}`;
        radio.value = String(optIndex);
        radio.checked = selectedIdx === optIndex;

        radio.addEventListener('change', () => {
            quizState.answers.set(q.id, optIndex);
            optionsList.querySelectorAll('.quiz-option-label').forEach(lbl => {
                lbl.classList.remove('quiz-option-selected');
            });
            label.classList.add('quiz-option-selected');
            renderQuizStepPills();
            updateQuizNavAndSubmit();
        });

        label.appendChild(radio);
        label.appendChild(createEl('span', '', optText));
        optionsList.appendChild(label);
    });

    card.appendChild(optionsList);
    bodyEl.appendChild(card);

    if (navEl) navEl.style.display = 'flex';
    if (counterEl) counterEl.textContent = `Question ${idx + 1} of ${total}`;
    if (prevBtn) prevBtn.disabled = idx === 0;
    if (nextBtn) nextBtn.disabled = idx === total - 1;

    renderQuizStepPills();
    updateQuizNavAndSubmit();
}

/**
 * Show the Submit button when on the last question or when all questions are answered.
 */
function updateQuizNavAndSubmit() {
    const submitEl = document.getElementById('dashboard-quiz-submit');
    const submitBtn = document.getElementById('quiz-submit-btn');
    if (!submitEl) return;

    const total = quizState.questions.length;
    const allAnswered = quizState.answers.size === total;
    const onLast = quizState.currentIndex === total - 1;

    submitEl.style.display = (onLast || allAnswered) ? 'flex' : 'none';

    if (submitBtn) {
        submitBtn.disabled = quizState.isSubmitting;
        submitBtn.textContent = allAnswered
            ? 'Submit Answers'
            : `Submit Answers (${quizState.answers.size}/${total} answered)`;
    }
}

/**
 * Move forward or backward between quiz questions.
 */
function quizNavigate(delta) {
    const nextIdx = quizState.currentIndex + delta;
    if (nextIdx < 0 || nextIdx >= quizState.questions.length) return;
    quizState.currentIndex = nextIdx;
    renderCurrentQuestion();
}

/**
 * Submit answers to POST /api/quizzes/:moduleId/attempts and show results.
 */
async function submitDashboardQuiz() {
    if (quizState.isSubmitting || !quizState.moduleId) return;

    const resultEl = document.getElementById('dashboard-quiz-result');
    const submitBtn = document.getElementById('quiz-submit-btn');
    const total = quizState.questions.length;

    if (quizState.answers.size < total) {
        if (resultEl) {
            resultEl.style.display = 'block';
            resultEl.className = 'quiz-score-banner score-banner-partial';
            resultEl.textContent = `Please answer all ${total} questions before submitting (${quizState.answers.size}/${total} answered).`;
        }
        return;
    }

    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
        if (resultEl) {
            resultEl.style.display = 'block';
            resultEl.className = 'quiz-score-banner score-banner-partial';
            resultEl.textContent = 'You appear to be offline. Reconnect and click Submit Answers again.';
        }
        return;
    }

    quizState.isSubmitting = true;
    if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = 'Grading on Server...';
    }

    const payload = {
        answers: quizState.questions.map(q => ({
            questionId: q.id,
            selectedIndex: quizState.answers.get(q.id)
        }))
    };

    try {
        const response = await fetch(`/api/quizzes/${encodeURIComponent(quizState.moduleId)}/attempts`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (response.status === 401) {
            if (resultEl) {
                resultEl.style.display = 'block';
                resultEl.className = 'quiz-score-banner score-banner-partial';
                resultEl.replaceChildren();
                resultEl.appendChild(createEl('p', '', 'Please sign in to save and grade your quiz attempt.'));
                const signBtn = createEl('button', 'btn-primary btn-sm', 'Sign In');
                signBtn.type = 'button';
                signBtn.style.marginTop = '0.75rem';
                signBtn.addEventListener('click', () => {
                    closeQuizPanel();
                    openAuthModal('login');
                });
                resultEl.appendChild(signBtn);
            }
            return;
        }

        if (!response.ok) {
            throw new Error(await readApiError(response));
        }

        const result = await response.json();

        if (resultEl) {
            resultEl.style.display = 'block';
            const isGood = result.percentage >= 70;
            resultEl.className = `quiz-score-banner ${isGood ? 'score-banner-success' : 'score-banner-partial'}`;
            resultEl.replaceChildren();

            const heading = createEl('h3', '', `Score: ${result.score} / ${result.totalQuestions} (${result.percentage}%)`);
            const msg = createEl(
                'p',
                '',
                isGood
                    ? 'Great job! Your score and attempt have been saved to the database.'
                    : 'Attempt recorded! Review the module concepts and try again to raise your best score.'
            );
            msg.style.marginTop = '0.4rem';
            resultEl.appendChild(heading);
            resultEl.appendChild(msg);

            if (Array.isArray(result.feedback) && result.feedback.length > 0) {
                const fbList = createEl('div', 'quiz-feedback-list');

                result.feedback.forEach((fb, i) => {
                    const qObj = quizState.questions.find(q => q.id === fb.questionId);
                    const fbItem = createEl('div', 'quiz-feedback-item');

                    const fbHeader = createEl('div', 'quiz-feedback-header');
                    fbHeader.appendChild(createEl('strong', '', `Q${i + 1}: ${qObj ? qObj.question : fb.questionId}`));
                    fbHeader.appendChild(createEl(
                        'span',
                        `card-badge ${fb.correct ? 'badge-secure' : 'badge-invalid'}`,
                        fb.correct ? 'CORRECT' : 'INCORRECT'
                    ));
                    fbItem.appendChild(fbHeader);

                    if (!fb.correct && typeof fb.correctAnswer === 'string') {
                        fbItem.appendChild(createEl('p', 'quiz-feedback-answer', `Correct Answer: ${fb.correctAnswer}`));
                    }

                    if (fb.explanation) {
                        fbItem.appendChild(createEl('p', 'quiz-feedback-explanation', fb.explanation));
                    }

                    fbList.appendChild(fbItem);
                });

                resultEl.appendChild(fbList);
            }
        }

        // Refresh dashboard progress cards if dashboard is loaded
        await loadDashboardProgress();

    } catch (err) {
        console.error('Failed to submit quiz:', err);
        if (resultEl) {
            resultEl.style.display = 'block';
            resultEl.className = 'quiz-score-banner score-banner-partial';
            resultEl.textContent = err instanceof TypeError
                ? 'Network error submitting quiz. Please check that the server is running and retry.'
                : `Submission failed: ${err.message}`;
        }
    } finally {
        quizState.isSubmitting = false;
        if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.textContent = 'Submit Answers';
        }
    }
}

// Modal accessibility: close on Escape key or backdrop click
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        const authModal = document.getElementById('auth-modal-overlay');
        if (authModal && authModal.style.display !== 'none') {
            closeAuthModal();
            return;
        }
        const panel = document.getElementById('dashboard-quiz-panel');
        if (panel && panel.style.display !== 'none') {
            closeQuizPanel();
        }
    }
});

document.addEventListener('click', (e) => {
    const authModal = document.getElementById('auth-modal-overlay');
    if (authModal && e.target === authModal) {
        closeAuthModal();
        return;
    }
    const panel = document.getElementById('dashboard-quiz-panel');
    if (panel && e.target === panel) {
        closeQuizPanel();
    }
});



// ============================================================================
// DASHBOARD INSIGHTS (RECOMMENDED NEXT STEP & REAL RECENT ACTIVITY)
// ============================================================================

/**
 * Render Recommended Next Step and Recent Activity strictly from real /api/progress data.
 */
function renderDashboardInsights(progressList) {
    const grid = document.getElementById('dashboard-insights-grid');
    const recEl = document.getElementById('dashboard-recommendation');
    const actEl = document.getElementById('dashboard-activity');
    if (!grid || !recEl || !actEl) return;

    grid.style.display = 'grid';
    recEl.replaceChildren();
    actEl.replaceChildren();

    // Helper: confirm target moduleId exists in MODULE_META and has a matching DOM view
    const hasValidModuleView = (id) => (
        typeof id === 'string' &&
        Object.prototype.hasOwnProperty.call(MODULE_META, id) &&
        Boolean(document.getElementById(`view-${id}`))
    );

    // 1. Recommended Next Step (derived from actual incomplete progress or unattempted quizzes)
    recEl.appendChild(createEl('div', 'workbench-eyebrow', 'RECOMMENDED NEXT STEP'));
    const nextIncomplete = progressList.find(p => !p.completed)
        || progressList.find(p => (p.attemptsCount || 0) === 0);

    if (nextIncomplete) {
        const targetId = hasValidModuleView(nextIncomplete.moduleId) ? nextIncomplete.moduleId : 'cryptography';
        const meta = MODULE_META[targetId];
        recEl.appendChild(createEl('h3', 'card-title', `Continue ${meta.title}`));
        recEl.appendChild(createEl(
            'p',
            'module-card-desc',
            (nextIncomplete.attemptsCount || 0) === 0
                ? `You have not attempted the ${meta.title} quiz yet. Launch the lab and test your understanding.`
                : `${meta.title} is still in progress (${nextIncomplete.attemptsCount} attempt(s), best score ${nextIncomplete.bestScore || 0}/${meta.totalQuestions}). Complete the module to advance.`
        ));
        const actions = createEl('div', 'module-card-actions');
        actions.style.marginTop = '0.75rem';
        const goBtn = createEl('button', 'btn-primary btn-sm', `Open ${meta.title}`);
        goBtn.type = 'button';
        goBtn.addEventListener('click', () => navigateTo(targetId));
        actions.appendChild(goBtn);
        recEl.appendChild(actions);
    } else {
        const missionView = document.getElementById('view-mission-room');
        if (missionView) {
            recEl.appendChild(createEl('h3', 'card-title', 'Enter the Mission Room'));
            recEl.appendChild(createEl('p', 'module-card-desc', 'All three core modules are marked complete. Put your skills together in the suspicious website investigation.'));
            const actions = createEl('div', 'module-card-actions');
            actions.style.marginTop = '0.75rem';
            const missionBtn = createEl('button', 'btn-primary btn-sm', 'Launch Mission Room');
            missionBtn.type = 'button';
            missionBtn.addEventListener('click', () => navigateTo('mission-room'));
            actions.appendChild(missionBtn);
            recEl.appendChild(actions);
        } else {
            const validModules = progressList.filter(p => hasValidModuleView(p.moduleId));
            const lowestMastery = validModules
                .slice()
                .sort((a, b) => {
                    const maxA = MODULE_META[a.moduleId].totalQuestions || 3;
                    const maxB = MODULE_META[b.moduleId].totalQuestions || 3;
                    return ((a.bestScore || 0) / maxA) - ((b.bestScore || 0) / maxB);
                })[0];
            const fallbackModuleId = lowestMastery ? lowestMastery.moduleId : 'cryptography';
            const reviewMeta = MODULE_META[fallbackModuleId];

            recEl.appendChild(createEl('h3', 'card-title', 'All Core Modules Completed'));
            recEl.appendChild(createEl(
                'p',
                'module-card-desc',
                `Great progress across all three modules. Revisit ${reviewMeta.title} or retake a quiz to sharpen your mastery score.`
            ));
            const actions = createEl('div', 'module-card-actions');
            actions.style.marginTop = '0.75rem';
            const quizBtn = createEl('button', 'btn-primary btn-sm', `Retake ${reviewMeta.title} Quiz`);
            quizBtn.type = 'button';
            quizBtn.addEventListener('click', () => startDashboardQuiz(fallbackModuleId, `${reviewMeta.title} Quiz`));
            actions.appendChild(quizBtn);
            recEl.appendChild(actions);
        }
    }

    // 2. Recent Activity (strictly from real recorded completions or quiz attempts)
    actEl.appendChild(createEl('div', 'workbench-eyebrow', 'RECENT ACTIVITY'));
    actEl.appendChild(createEl('h3', 'card-title', 'Recorded Module Updates'));

    const activeRecords = progressList
        .filter(p => p.completed || (p.attemptsCount || 0) > 0)
        .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));

    if (activeRecords.length === 0) {
        actEl.appendChild(createEl('p', 'module-card-desc', 'No recorded module activity yet. Complete a module or submit a quiz to see real activity here.'));
        return;
    }

    const list = createEl('ul', 'dashboard-activity-list');
    activeRecords.forEach(item => {
        const meta = MODULE_META[item.moduleId] || { title: item.moduleId, totalQuestions: 3 };
        const li = createEl('li', 'dashboard-activity-item');

        const left = createEl('div', 'activity-main');
        left.appendChild(createEl('strong', '', meta.title));
        const statusText = item.completed ? 'Completed' : 'In Progress';
        left.appendChild(createEl('span', 'activity-meta', `${statusText} - ${item.attemptsCount || 0} attempt(s) - Best ${item.bestScore || 0}/${meta.totalQuestions}`));

        let dateStr = 'Date unavailable';
        if (item.updatedAt) {
            const parsed = new Date(item.updatedAt);
            if (!Number.isNaN(parsed.getTime())) {
                dateStr = parsed.toLocaleString();
            }
        }
        const right = createEl('span', 'activity-time', dateStr);

        li.appendChild(left);
        li.appendChild(right);
        list.appendChild(li);
    });
    actEl.appendChild(list);
}

// ============================================================================
// MISSION ROOM: INVESTIGATE A SUSPICIOUS WEBSITE
// ============================================================================

const MISSION_SCENARIO = {
    name: 'Investigate a Suspicious Website',
    stages: [
        {
            id: 'networking',
            label: '1. Networking',
            moduleId: 'networking',
            title: 'Stage 1: Networking Evidence (DNS & HTTP)',
            instructions: 'Inspect the sample DNS records and HTTP response headers captured from the suspicious portal "login-verify-portal.example".',
            evidence: [
                {
                    label: 'Sample DNS Zone Excerpt',
                    content: 'login-verify-portal.example.   60   IN   A     203.0.113.45\nlogin-verify-portal.example.   60   IN   TXT   "v=spf1 -all" (No valid mail auth)'
                },
                {
                    label: 'Sample HTTP Form & Response Headers',
                    content: 'HTTP/1.1 200 OK\nContent-Type: text/html; charset=UTF-8\n(Missing Strict-Transport-Security header)\n\nForm Target: <form method="POST" action="http://login-verify-portal.example/auth">'
                }
            ],
            questions: [
                {
                    id: 'm-net-1',
                    prompt: 'Which networking indicator shows that user credentials submitted on this login form are exposed in transit?',
                    options: [
                        'The DNS record has a 60-second TTL.',
                        'The form posts credentials over unencrypted http:// (Port 80) with no HSTS.',
                        'The server returned HTTP status 200 OK.'
                    ],
                    correctIndex: 1,
                    explanation: 'Submitting credentials over plain HTTP (Port 80) sends passwords in cleartext without TLS encryption (HTTPS / Port 443).'
                }
            ]
        },
        {
            id: 'web-security',
            label: '2. Web Security',
            moduleId: 'web-security',
            title: 'Stage 2: Web Security Evidence (Simulated Login)',
            instructions: 'Examine the controlled backend login query snippet and the test payload entered into the username field.',
            evidence: [
                {
                    label: 'Simulated Vulnerable Server Query',
                    content: "const query = \"SELECT id, role FROM users WHERE username = '\" + username + \"' AND password = '\" + password + \"'\";"
                },
                {
                    label: 'Sample Payload Tested in Isolated Lab',
                    content: "username = admin' OR '1'='1' --"
                }
            ],
            questions: [
                {
                    id: 'm-web-1',
                    prompt: 'Why does the simulated payload bypass authentication here, and what is the proper fix?',
                    options: [
                        'It triggers SQL Injection via string concatenation; fix by using parameterized queries.',
                        'It triggers Reflected XSS; fix by changing HTTP GET to POST.',
                        'It overflows the TCP buffer; fix by switching to UDP.'
                    ],
                    correctIndex: 0,
                    explanation: 'Concatenating untrusted input directly into SQL lets quotes alter query logic. Parameterized queries separate SQL structure from literal data.'
                }
            ]
        },
        {
            id: 'cryptography',
            label: '3. Cryptography',
            moduleId: 'cryptography',
            title: 'Stage 3: Cryptography Evidence (SHA-256 Fingerprints)',
            instructions: 'Compare the expected baseline SHA-256 hash of auth-config.json against the hash observed on the suspicious server.',
            evidence: [
                {
                    label: 'Expected Baseline SHA-256 (auth-config.json)',
                    content: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
                },
                {
                    label: 'Observed Sample SHA-256 (auth-config.json)',
                    content: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'
                }
            ],
            questions: [
                {
                    id: 'm-cry-1',
                    prompt: 'What does comparing these two SHA-256 fingerprints tell you?',
                    options: [
                        'The file is unchanged because both hashes are 64 hexadecimal characters.',
                        'The file content has changed (tampered or modified), because SHA-256 digests differ.',
                        'You can decrypt the observed hash to recover the original file.'
                    ],
                    correctIndex: 1,
                    explanation: 'Cryptographic hashes are deterministic and exhibit the avalanche effect: any modification to the file produces a completely different 256-bit digest.'
                }
            ]
        },
        {
            id: 'assessment',
            label: '4. Final Assessment',
            moduleId: null,
            title: 'Stage 4: Final Scenario Assessment',
            instructions: 'Synthesize your findings across all three domains before generating the Final Investigation Report.',
            evidence: [
                {
                    label: 'Investigation Summary So Far',
                    content: '1. Cleartext HTTP login form (Port 80)\n2. SQL Injection via string concatenation\n3. Modified auth-config.json SHA-256 digest'
                }
            ],
            questions: [
                {
                    id: 'm-fin-1',
                    prompt: 'Which combination of defenses addresses all three weaknesses found in this simulated website?',
                    options: [
                        'Enforce HTTPS (TLS), use parameterized SQL queries, and verify file integrity with SHA-256.',
                        'Switch DNS from UDP to TCP and hide the form with CSS.',
                        'Replace SHA-256 with a Caesar cipher shift of 13.'
                    ],
                    correctIndex: 0,
                    explanation: 'HTTPS protects credentials in transit, parameterized queries stop SQL Injection, and SHA-256 checksums detect unauthorized file changes.'
                },
                {
                    id: 'm-fin-2',
                    prompt: 'If a single character in auth-config.json were altered, approximately what percentage of bits in its SHA-256 hash would flip?',
                    options: [
                        'About 1%',
                        'About 50% (Avalanche Effect)',
                        '100% of bits'
                    ],
                    correctIndex: 1,
                    explanation: 'A strong cryptographic hash function targets ~50% bit divergence on any input change, preventing attackers from predicting hash relationships.'
                }
            ]
        }
    ]
};

const missionState = {
    initialized: false,
    currentStageIndex: 0,
    answers: new Map(), // questionId -> selectedIndex
    reportGenerated: false
};

/**
 * Reset in-memory Mission Room state and clear rendered containers so
 * simulation answers never leak across student accounts in the same browser session.
 */
function resetMissionState() {
    missionState.initialized = false;
    missionState.currentStageIndex = 0;
    missionState.answers.clear();
    missionState.reportGenerated = false;

    const navEl = document.getElementById('mission-stage-nav');
    const stageEl = document.getElementById('mission-stage-content');
    const reportEl = document.getElementById('mission-report-panel');
    if (navEl) navEl.replaceChildren();
    if (stageEl) {
        stageEl.replaceChildren();
        stageEl.style.display = 'block';
    }
    if (reportEl) {
        reportEl.replaceChildren();
        reportEl.style.display = 'none';
    }

    if (typeof currentView !== 'undefined' && currentView === 'mission-room') {
        initMissionRoom();
    }
}

/**
 * Initialize Mission Room when navigated to.
 */
function initMissionRoom() {
    if (!missionState.initialized) {
        missionState.initialized = true;
        missionState.currentStageIndex = 0;
        missionState.reportGenerated = false;
    }
    renderMissionStageBar();
    renderMissionStage();
}

/**
 * Render stage tabs + Report tab.
 */
function renderMissionStageBar() {
    const navEl = document.getElementById('mission-stage-nav');
    if (!navEl) return;
    navEl.replaceChildren();

    MISSION_SCENARIO.stages.forEach((stage, idx) => {
        const isDone = stage.questions.every(q => missionState.answers.has(q.id));
        const btn = createEl('button', 'mission-stage-btn');
        btn.type = 'button';
        btn.setAttribute('role', 'tab');
        btn.setAttribute('aria-selected', String(!missionState.reportGenerated && missionState.currentStageIndex === idx));

        if (!missionState.reportGenerated && missionState.currentStageIndex === idx) {
            btn.classList.add('active');
        }
        if (isDone) {
            btn.classList.add('stage-done');
        }

        btn.textContent = isDone ? `${stage.label} \u2713` : stage.label;
        btn.addEventListener('click', () => {
            missionState.reportGenerated = false;
            missionState.currentStageIndex = idx;
            const reportEl = document.getElementById('mission-report-panel');
            if (reportEl) reportEl.style.display = 'none';
            const stageCard = document.getElementById('mission-stage-content');
            if (stageCard) stageCard.style.display = 'block';
            renderMissionStageBar();
            renderMissionStage();
        });
        navEl.appendChild(btn);
    });

    const reportBtn = createEl('button', 'mission-stage-btn');
    reportBtn.type = 'button';
    reportBtn.setAttribute('role', 'tab');
    reportBtn.setAttribute('aria-selected', String(missionState.reportGenerated));
    if (missionState.reportGenerated) reportBtn.classList.add('active');
    reportBtn.textContent = '5. Final Report';
    reportBtn.addEventListener('click', generateMissionReport);
    navEl.appendChild(reportBtn);
}

/**
 * Render the active Mission Room stage evidence and questions.
 */
function renderMissionStage() {
    const stageEl = document.getElementById('mission-stage-content');
    const reportEl = document.getElementById('mission-report-panel');
    if (!stageEl) return;

    if (missionState.reportGenerated) {
        stageEl.style.display = 'none';
        if (reportEl) reportEl.style.display = 'block';
        return;
    }

    stageEl.style.display = 'block';
    if (reportEl) reportEl.style.display = 'none';
    stageEl.replaceChildren();

    const idx = missionState.currentStageIndex;
    const stage = MISSION_SCENARIO.stages[idx];

    const header = createEl('div', 'panel-header');
    header.appendChild(createEl('h2', 'card-title', stage.title));
    const answeredInStage = stage.questions.filter(q => missionState.answers.has(q.id)).length;
    header.appendChild(createEl('span', 'card-badge badge-private', `${answeredInStage} / ${stage.questions.length} answered`));
    stageEl.appendChild(header);

    stageEl.appendChild(createEl('p', 'module-card-desc', stage.instructions));

    // Evidence panels
    const evidenceWrap = createEl('div', 'mission-evidence-grid');
    stage.evidence.forEach(ev => {
        const panel = createEl('div', 'mission-evidence-panel');
        panel.appendChild(createEl('div', 'mission-evidence-label', ev.label));
        const pre = createEl('pre', 'mission-code-block', ev.content);
        panel.appendChild(pre);
        evidenceWrap.appendChild(panel);
    });
    stageEl.appendChild(evidenceWrap);

    // Real Web Crypto SHA-256 check in Stage 3 (Cryptography)
    if (stage.id === 'cryptography' && window.crypto && window.crypto.subtle) {
        const verifyRow = createEl('div', 'module-card-actions');
        verifyRow.style.marginBottom = '1rem';
        const verifyBtn = createEl('button', 'btn-secondary btn-sm', 'Verify Sample Hash via Web Crypto API');
        verifyBtn.type = 'button';
        const verifyOut = createEl('span', 'activity-meta', '');
        verifyOut.style.alignSelf = 'center';

        verifyBtn.addEventListener('click', async () => {
            const sampleModifiedText = '{"role":"admin","authBypass":true}';
            const buf = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(sampleModifiedText));
            const hex = Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
            verifyOut.textContent = `Live Web Crypto SHA-256 of modified sample: ${hex.slice(0, 24)}... (differs from baseline)`;
        });

        verifyRow.appendChild(verifyBtn);
        verifyRow.appendChild(verifyOut);
        stageEl.appendChild(verifyRow);
    }

    // Stage questions
    stage.questions.forEach(q => {
        const qCard = createEl('div', 'quiz-question-card');
        qCard.appendChild(createEl('div', 'quiz-question-text', q.prompt));

        const opts = createEl('div', 'quiz-options');
        const selectedIdx = missionState.answers.get(q.id);

        q.options.forEach((optText, optIdx) => {
            const label = createEl('label', 'quiz-option-label');
            if (selectedIdx === optIdx) label.classList.add('quiz-option-selected');

            const radio = document.createElement('input');
            radio.type = 'radio';
            radio.name = `mission-${q.id}`;
            radio.value = String(optIdx);
            radio.checked = selectedIdx === optIdx;

            radio.addEventListener('change', () => {
                missionState.answers.set(q.id, optIdx);
                opts.querySelectorAll('.quiz-option-label').forEach(l => l.classList.remove('quiz-option-selected'));
                label.classList.add('quiz-option-selected');
                renderMissionStageBar();
                const badge = stageEl.querySelector('.card-badge');
                if (badge) {
                    const count = stage.questions.filter(sq => missionState.answers.has(sq.id)).length;
                    badge.textContent = `${count} / ${stage.questions.length} answered`;
                }
            });

            label.appendChild(radio);
            label.appendChild(createEl('span', '', optText));
            opts.appendChild(label);
        });

        qCard.appendChild(opts);
        stageEl.appendChild(qCard);
    });

    // Stage navigation controls
    const navRow = createEl('div', 'quiz-nav-row');
    const prevBtn = createEl('button', 'btn-secondary', 'Previous Stage');
    prevBtn.type = 'button';
    prevBtn.disabled = idx === 0;
    prevBtn.addEventListener('click', () => {
        missionState.currentStageIndex = Math.max(0, idx - 1);
        renderMissionStageBar();
        renderMissionStage();
    });
    navRow.appendChild(prevBtn);

    if (idx < MISSION_SCENARIO.stages.length - 1) {
        const nextBtn = createEl('button', 'btn-primary', 'Next Stage');
        nextBtn.type = 'button';
        nextBtn.addEventListener('click', () => {
            missionState.currentStageIndex = idx + 1;
            renderMissionStageBar();
            renderMissionStage();
        });
        navRow.appendChild(nextBtn);
    } else {
        const finishBtn = createEl('button', 'btn-primary', 'Generate Final Report');
        finishBtn.type = 'button';
        finishBtn.addEventListener('click', generateMissionReport);
        navRow.appendChild(finishBtn);
    }

    stageEl.appendChild(navRow);
}

/**
 * Generate the Final Investigation Report from actual submitted stage answers.
 */
function generateMissionReport() {
    const stageEl = document.getElementById('mission-stage-content');
    const reportEl = document.getElementById('mission-report-panel');
    if (!reportEl) return;

    missionState.reportGenerated = true;
    renderMissionStageBar();
    if (stageEl) stageEl.style.display = 'none';
    reportEl.style.display = 'block';
    reportEl.replaceChildren();

    const completedStages = MISSION_SCENARIO.stages.filter(
        s => s.questions.every(q => missionState.answers.has(q.id))
    ).length;

    const allQuestions = [];
    MISSION_SCENARIO.stages.forEach(stage => {
        stage.questions.forEach(q => allQuestions.push({ stage, q }));
    });

    let answeredCount = 0;
    let correctCount = 0;
    const suggestedModules = new Set();
    let stage4NeedsReview = false;

    allQuestions.forEach(({ stage, q }) => {
        if (missionState.answers.has(q.id)) {
            answeredCount += 1;
            if (missionState.answers.get(q.id) === q.correctIndex) {
                correctCount += 1;
            } else if (stage.moduleId) {
                suggestedModules.add(stage.moduleId);
            } else {
                stage4NeedsReview = true;
            }
        } else if (stage.moduleId) {
            suggestedModules.add(stage.moduleId);
        } else {
            stage4NeedsReview = true;
        }
    });

    // Header
    const header = createEl('div', 'panel-header');
    header.appendChild(createEl('h2', 'card-title', `Final Investigation Report: ${MISSION_SCENARIO.name}`));
    header.appendChild(createEl(
        'span',
        `card-badge ${answeredCount === allQuestions.length && correctCount === allQuestions.length ? 'badge-secure' : 'badge-loopback'}`,
        `${completedStages} / ${MISSION_SCENARIO.stages.length} Stages Completed`
    ));
    reportEl.appendChild(header);

    // Summary metrics (strictly derived from submitted responses)
    const summaryRow = createEl('div', 'mission-report-summary');
    summaryRow.appendChild(buildStatPill('Stages Completed', `${completedStages} / ${MISSION_SCENARIO.stages.length}`, ''));
    summaryRow.appendChild(buildStatPill('Questions Answered', `${answeredCount} / ${allQuestions.length}`, 'stat-cyan'));
    summaryRow.appendChild(buildStatPill('Verified Correct', `${correctCount} / ${allQuestions.length}`, 'stat-green'));
    reportEl.appendChild(summaryRow);

    if (answeredCount < allQuestions.length) {
        reportEl.appendChild(createEl(
            'div',
            'info-box',
            `You have answered ${answeredCount} of ${allQuestions.length} investigation questions. Complete all stages for a full assessment.`
        ));
    }

    // Per-question breakdown
    const breakdownList = createEl('div', 'mission-report-list');
    allQuestions.forEach(({ stage, q }) => {
        const item = createEl('div', 'mission-report-item');
        const submittedIdx = missionState.answers.get(q.id);
        const isAnswered = submittedIdx !== undefined;
        const isCorrect = isAnswered && submittedIdx === q.correctIndex;

        const top = createEl('div', 'panel-header');
        top.appendChild(createEl('strong', '', `${stage.label}: ${q.prompt}`));

        let pillText = 'UNANSWERED';
        let pillClass = 'badge-invalid';
        if (isAnswered) {
            pillText = isCorrect ? 'CORRECT' : 'INCORRECT';
            pillClass = isCorrect ? 'badge-secure' : 'badge-invalid';
        }
        top.appendChild(createEl('span', `card-badge ${pillClass}`, pillText));
        item.appendChild(top);

        const submittedText = isAnswered ? q.options[submittedIdx] : 'No response submitted';
        item.appendChild(createEl('p', 'module-card-desc', `Submitted Answer: ${submittedText}`));
        if (isAnswered) {
            item.appendChild(createEl('p', 'mission-report-explanation', `Explanation: ${q.explanation}`));
        }

        breakdownList.appendChild(item);
    });
    reportEl.appendChild(breakdownList);

    // Suggested topics for further learning
    const suggestionsBox = createEl('div', 'mission-suggestions-box');
    suggestionsBox.appendChild(createEl('h3', 'card-title', 'Suggested Topics for Further Learning'));

    const hasValidModuleView = (id) => (
        typeof id === 'string' &&
        Object.prototype.hasOwnProperty.call(MODULE_META, id) &&
        Boolean(document.getElementById(`view-${id}`))
    );
    const assessmentStageIndex = MISSION_SCENARIO.stages.findIndex(s => s.id === 'assessment');

    if (suggestedModules.size === 0 && !stage4NeedsReview && answeredCount === allQuestions.length) {
        suggestionsBox.appendChild(createEl('p', 'module-card-desc', 'You answered every stage correctly. Review any module anytime to reinforce concepts.'));
    } else if (suggestedModules.size === 0 && stage4NeedsReview) {
        suggestionsBox.appendChild(createEl(
            'p',
            'module-card-desc',
            'Your Stage 1-3 evidence answers are all correct, but Stage 4 (Final Assessment) is incomplete or needs review. Revisit Stage 4 to synthesize all three defenses.'
        ));
        if (assessmentStageIndex >= 0) {
            const actionRow = createEl('div', 'module-card-actions');
            const stage4Btn = createEl('button', 'btn-secondary btn-sm', 'Review Stage 4: Final Assessment');
            stage4Btn.type = 'button';
            stage4Btn.addEventListener('click', () => {
                missionState.currentStageIndex = assessmentStageIndex;
                missionState.reportGenerated = false;
                renderMissionStageBar();
                renderMissionStage();
            });
            actionRow.appendChild(stage4Btn);
            suggestionsBox.appendChild(actionRow);
        }
    } else {
        const modList = createEl('div', 'module-card-actions');
        Array.from(suggestedModules).forEach(modId => {
            if (!hasValidModuleView(modId)) return;
            const meta = MODULE_META[modId];
            const btn = createEl('button', 'btn-secondary btn-sm', `Review ${meta.title}`);
            btn.type = 'button';
            btn.addEventListener('click', () => navigateTo(modId));
            modList.appendChild(btn);
        });
        if (stage4NeedsReview && assessmentStageIndex >= 0) {
            const stage4Btn = createEl('button', 'btn-secondary btn-sm', 'Review Stage 4: Final Assessment');
            stage4Btn.type = 'button';
            stage4Btn.addEventListener('click', () => {
                missionState.currentStageIndex = assessmentStageIndex;
                missionState.reportGenerated = false;
                renderMissionStageBar();
                renderMissionStage();
            });
            modList.appendChild(stage4Btn);
        }
        suggestionsBox.appendChild(modList);
    }
    reportEl.appendChild(suggestionsBox);

    // Report footer actions
    const footerActions = createEl('div', 'quiz-nav-row');
    const resetBtn = createEl('button', 'btn-secondary', 'Retake Investigation');
    resetBtn.type = 'button';
    resetBtn.addEventListener('click', () => {
        missionState.answers.clear();
        missionState.currentStageIndex = 0;
        missionState.reportGenerated = false;
        renderMissionStageBar();
        renderMissionStage();
    });
    const dashBtn = createEl('button', 'btn-primary', 'Back to Dashboard');
    dashBtn.type = 'button';
    dashBtn.addEventListener('click', () => navigateTo('dashboard'));

    footerActions.appendChild(resetBtn);
    footerActions.appendChild(dashBtn);
    reportEl.appendChild(footerActions);
}
