/**
 * CYBERLAB — Progress Routes
 * 
 * Handles progress tracking for the 3 core modules:
 * - cryptography
 * - web-security
 * - networking
 * 
 * Follows agreed contracts in docs/api-contracts.md.
 */

const express = require('express');
const router = express.Router();
const db = require('../database');
const { requireAuth } = require('../middleware/auth');

// All progress routes are scoped to the authenticated student
router.use(requireAuth);

// Allowed module identifiers (strictly enforced)
const VALID_MODULES = ['cryptography', 'web-security', 'networking'];

/**
 * Helper: Converts database snake_case row to API camelCase format with boolean completed
 */
function formatProgress(row) {
    return {
        moduleId: row.module_id,
        completed: Boolean(row.completed),
        attemptsCount: row.attempts_count,
        bestScore: row.best_score,
        updatedAt: row.updated_at
    };
}

/**
 * GET /api/progress
 * Retrieves overall progress across all modules
 */
router.get('/', (req, res) => {
    try {
        const rows = db.prepare(`
            SELECT module_id, completed, attempts_count, best_score, updated_at
            FROM module_progress
            WHERE student_id = ?
            ORDER BY module_id ASC
        `).all(req.student.id);

        res.json({
            progress: rows.map(formatProgress)
        });
    } catch (err) {
        console.error('Error fetching progress:', err);
        res.status(500).json({ error: 'Failed to retrieve progress' });
    }
});

/**
 * GET /api/progress/:moduleId
 * Retrieves progress for a single specific module
 */
router.get('/:moduleId', (req, res) => {
    const { moduleId } = req.params;

    if (!VALID_MODULES.includes(moduleId)) {
        return res.status(404).json({ error: 'Invalid module ID' });
    }

    try {
        const row = db.prepare(`
            SELECT module_id, completed, attempts_count, best_score, updated_at
            FROM module_progress
            WHERE student_id = ? AND module_id = ?
        `).get(req.student.id, moduleId);

        if (!row) {
            return res.status(404).json({ error: 'Module progress not found' });
        }

        res.json(formatProgress(row));
    } catch (err) {
        console.error(`Error fetching progress for ${moduleId}:`, err);
        res.status(500).json({ error: 'Failed to retrieve module progress' });
    }
});

/**
 * PUT /api/progress/:moduleId/complete
 * Marks a specific module as completed
 */
router.put('/:moduleId/complete', (req, res) => {
    const { moduleId } = req.params;

    if (!VALID_MODULES.includes(moduleId)) {
        return res.status(404).json({ error: 'Invalid module ID' });
    }

    try {
        const now = new Date().toISOString();
        const updateStmt = db.prepare(`
            UPDATE module_progress
            SET completed = 1, updated_at = ?
            WHERE student_id = ? AND module_id = ?
        `);

        const result = updateStmt.run(now, req.student.id, moduleId);

        if (result.changes === 0) {
            return res.status(404).json({ error: 'Module progress not found' });
        }

        res.json({
            moduleId,
            completed: true
        });
    } catch (err) {
        console.error(`Error updating progress for ${moduleId}:`, err);
        res.status(500).json({ error: 'Failed to update module progress' });
    }
});

module.exports = router;

