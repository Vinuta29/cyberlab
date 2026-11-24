/**
 * CYBERLAB — Core Client Application Logic
 * 
 * Manages view routing and progress polling.
 */

// Current active view
let currentView = 'networking';

/**
 * Switch top-level navigation view
 */
function navigateTo(viewId) {
    // Hide all views
    const views = document.querySelectorAll('.view-section');
    views.forEach(v => v.classList.remove('active'));

    // Remove active class from all nav buttons
    const navButtons = document.querySelectorAll('.nav-btn');
    navButtons.forEach(btn => btn.classList.remove('active'));

    // Activate selected view
    const targetView = document.getElementById(`view-${viewId}`);
    const targetNav = document.getElementById(`nav-${viewId}`);

    if (targetView) targetView.classList.add('active');
    if (targetNav) targetNav.classList.add('active');

    currentView = viewId;

    // If switching to dashboard, refresh progress
    if (viewId === 'dashboard') {
        loadDashboardProgress();
    }
}

/**
 * Fetch progress from backend and update dashboard cards
 */
async function loadDashboardProgress() {
    const container = document.getElementById('dashboard-progress-cards');
    if (!container) return;

    try {
        const response = await fetch('/api/progress');
        const data = await response.json();

        if (!data.progress) return;

        container.innerHTML = data.progress.map(item => `
            <div class="card">
                <div class="panel-header">
                    <h3 class="card-title">${item.moduleId.toUpperCase()}</h3>
                    <span class="card-badge ${item.completed ? 'badge-secure' : 'badge-invalid'}">
                        ${item.completed ? 'COMPLETED' : 'IN PROGRESS'}
                    </span>
                </div>
                <p style="color: var(--text-secondary); margin-bottom: 0.75rem;">
                    Attempts Recorded: <strong style="color: var(--accent-cyan);">${item.attemptsCount}</strong>
                </p>
                <p style="color: var(--text-secondary); margin-bottom: 1rem;">
                    Best Quiz Score: <strong style="color: var(--accent-green);">${item.bestScore}</strong>
                </p>
                <button class="btn-secondary" onclick="navigateTo('${item.moduleId}')">
                    Open Module &rarr;
                </button>
            </div>
        `).join('');

    } catch (err) {
        console.error('Failed to load dashboard progress:', err);
    }
}

// Initial setup on DOM ready
document.addEventListener('DOMContentLoaded', () => {
    // Default view is networking (Member 4's primary workspace)
    navigateTo('networking');
});

