/**
 * CYBERLAB — Shared Quiz Routes
 * 
 * Implements agreed quiz contracts:
 * - GET  /api/quizzes/:moduleId           -> Returns questions (without answer keys)
 * - POST /api/quizzes/:moduleId/attempts  -> Evaluates answers on server, saves attempt, updates progress
 */

const express = require('express');
const router = express.Router();
const path = require('path');
const db = require('../database');
const { requireAuth } = require('../middleware/auth');

// Allowed module identifiers (strictly enforced)
const VALID_MODULES = ['cryptography', 'web-security', 'networking'];

// Load quiz bank from backend/data/quizzes.json
const quizzesData = require('../data/quizzes.json');

/**
 * Helper: Strips the secret `correctIndex` from questions before returning them to the client
 */
function sanitizeQuestions(questions) {
    return questions.map(q => ({
        id: q.id,
        question: q.question,
        options: q.options
    }));
}

/**
 * GET /api/quizzes/:moduleId
 * Returns quiz questions for a module with correct answers hidden
 */
router.get('/:moduleId', (req, res) => {
    const { moduleId } = req.params;

    if (!VALID_MODULES.includes(moduleId)) {
        return res.status(404).json({ error: 'Invalid module ID' });
    }

    const moduleQuestions = quizzesData[moduleId];
    if (!moduleQuestions || moduleQuestions.length === 0) {
        return res.status(404).json({ error: 'Quiz not found for this module' });
    }

    res.json({
        moduleId,
        questions: sanitizeQuestions(moduleQuestions)
    });
});

/**
 * POST /api/quizzes/:moduleId/attempts
 * Validates submitted answers, calculates score, records attempt, and updates module progress
 */
router.post('/:moduleId/attempts', requireAuth, (req, res) => {
    const { moduleId } = req.params;

    // 1. Validate module ID
    if (!VALID_MODULES.includes(moduleId)) {
        return res.status(404).json({ error: 'Invalid module ID' });
    }

    const moduleQuestions = quizzesData[moduleId];
    if (!moduleQuestions || moduleQuestions.length === 0) {
        return res.status(404).json({ error: 'Quiz not found for this module' });
    }

    // 2. Validate request body
    const answers = req.body && req.body.answers;
    if (!Array.isArray(answers)) {
        return res.status(400).json({ error: 'Invalid submission: "answers" must be an array' });
    }

    const totalQuestions = moduleQuestions.length;
    if (answers.length !== totalQuestions) {
        return res.status(400).json({
            error: `Incomplete submission: expected ${totalQuestions} answers, received ${answers.length}`
        });
    }

    // Build question map for fast, reliable O(1) lookup
    const questionMap = new Map();
    for (const q of moduleQuestions) {
        questionMap.set(q.id, q);
    }

    // 3. Score calculation on server (never trust client-supplied scores)
    let score = 0;
    const seenQuestionIds = new Set();
    const feedback = [];

    // Validate that each submitted answer is complete, unique, and belongs to this quiz
    for (const ans of answers) {
        if (
            !ans ||
            typeof ans.questionId !== 'string' ||
            typeof ans.selectedIndex !== 'number' ||
            !Number.isInteger(ans.selectedIndex)
        ) {
            return res.status(400).json({
                error: 'Invalid answer format: each answer must have questionId and an integer selectedIndex'
            });
        }

        if (seenQuestionIds.has(ans.questionId)) {
            return res.status(400).json({
                error: `Duplicate question ID in submission: ${ans.questionId}`
            });
        }
        seenQuestionIds.add(ans.questionId);

        const question = questionMap.get(ans.questionId);
        if (!question) {
            return res.status(400).json({ error: `Unknown question ID: ${ans.questionId}` });
        }

        if (ans.selectedIndex < 0 || ans.selectedIndex >= question.options.length) {
            return res.status(400).json({ error: `Selected index out of range for question: ${ans.questionId}` });
        }

        const correct = ans.selectedIndex === question.correctIndex;
        if (correct) {
            score += 1;
        }

        feedback.push({
            questionId: question.id,
            correct,
            selectedIndex: ans.selectedIndex,
            correctIndex: question.correctIndex,
            correctAnswer: question.options[question.correctIndex],
            explanation: question.explanation || ''
        });
    }

    const percentage = Math.round((score / totalQuestions) * 100);
    const attemptedAt = new Date().toISOString();

    try {
        // 4. Atomic database update using a transaction
        const recordAttemptTx = db.transaction(() => {
            // A. Insert attempt history record scoped to student_id
            const insertAttemptStmt = db.prepare(`
                INSERT INTO quiz_attempts (student_id, module_id, score, total_questions, attempted_at)
                VALUES (?, ?, ?, ?, ?)
            `);
            insertAttemptStmt.run(req.student.id, moduleId, score, totalQuestions, attemptedAt);

            // B. Update module_progress: increment attempts_count, update best_score, update timestamp
            const updateProgressStmt = db.prepare(`
                UPDATE module_progress
                SET attempts_count = attempts_count + 1,
                    best_score = MAX(best_score, ?),
                    updated_at = ?
                WHERE student_id = ? AND module_id = ?
            `);
            updateProgressStmt.run(score, attemptedAt, req.student.id, moduleId);
        });

        recordAttemptTx();

        // 5. Return agreed response format with HTTP 201 Created
        res.status(201).json({
            moduleId,
            score,
            totalQuestions,
            percentage,
            feedback
        });

    } catch (err) {
        console.error('Error saving quiz attempt:', err);
        res.status(500).json({ error: 'Failed to record quiz attempt' });
    }
});

module.exports = router;
