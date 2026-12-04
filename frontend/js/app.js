/**
 * CYBERLAB — Core Client Application Logic
 *
 * Manages top-level view routing.
 * dashboard.js handles all dashboard-specific behaviour (progress loading, quiz system).
 *
 * Concept: This file is the "traffic controller" of the frontend.
 * When you click "Networking" in the nav bar, navigateTo('networking') runs.
 * It hides every section, then shows only the one you asked for.
 */

// Track which view is currently shown
let currentView = 'dashboard';

/**
 * navigateTo(viewId)
 *
 * Switches the visible section of the page.
 * - Removes the CSS class "active" from all .view-section elements (they all go display:none)
 * - Adds "active" to only the target section (it goes display:block with a fade animation)
 * - Updates the nav bar so the correct button lights up in cyan
 *
 * Example call: navigateTo('networking')
 * This will show #view-networking and highlight #nav-networking
 */
function navigateTo(viewId) {
    // Step 1: Hide ALL view sections
    const views = document.querySelectorAll('.view-section');
    views.forEach(v => v.classList.remove('active'));

    // Step 2: Remove "active" highlight from ALL nav buttons
    const navButtons = document.querySelectorAll('.nav-btn');
    navButtons.forEach(btn => btn.classList.remove('active'));

    // Step 3: Show only the requested view
    const targetView = document.getElementById('view-' + viewId);
    const targetNav = document.getElementById('nav-' + viewId);

    if (targetView) targetView.classList.add('active');
    if (targetNav)  targetNav.classList.add('active');

    currentView = viewId;

    // Close mobile nav drawer after selecting a route
    const nav = document.getElementById('primary-nav');
    const toggleBtn = document.getElementById('mobile-nav-toggle');
    if (nav && nav.classList.contains('nav-open')) {
        nav.classList.remove('nav-open');
        if (toggleBtn) toggleBtn.setAttribute('aria-expanded', 'false');
    }

    // Step 4: If going to dashboard or mission-room, initialize view state
    if (viewId === 'dashboard') {
        loadDashboardProgress();
    } else if (viewId === 'mission-room' && typeof initMissionRoom === 'function') {
        initMissionRoom();
    }
}

/**
 * Toggle mobile navigation drawer below 720px viewport width.
 */
function toggleMobileNav() {
    const nav = document.getElementById('primary-nav');
    const toggleBtn = document.getElementById('mobile-nav-toggle');
    if (!nav) return;

    const isOpen = nav.classList.toggle('nav-open');
    if (toggleBtn) {
        toggleBtn.setAttribute('aria-expanded', String(isOpen));
    }
}

/**
 * openModuleQuiz(moduleId, title)
 *
 * Called from the "Start Quiz" button inside any module view.
 * Opens the unified quiz modal right over the current view so the user
 * is never yanked away from the module they are studying.
 */
function openModuleQuiz(moduleId, title) {
    startDashboardQuiz(moduleId, title);
}

// ─── Boot ────────────────────────────────────────────────────────────────────
// When the HTML is fully parsed, show the dashboard (default page).
document.addEventListener('DOMContentLoaded', () => {
    navigateTo('dashboard');
});

