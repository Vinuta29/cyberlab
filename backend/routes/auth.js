/**
 * CYBERLAB — Student Authentication Routes
 *
 * - POST /api/auth/register -> Create student account, seed module_progress, set HttpOnly cookie
 * - POST /api/auth/login    -> Verify credentials, set HttpOnly cookie
 * - POST /api/auth/logout   -> Clear session cookie
 * - GET  /api/auth/me       -> Return current authenticated student (or null)
 */

const express = require('express');
const router = express.Router();
const db = require('../database');
const {
    hashPassword,
    verifyPassword,
    setSessionCookie,
    clearSessionCookie
} = require('../middleware/auth');

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * POST /api/auth/register
 */
router.post('/register', (req, res) => {
    const rawName = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (rawName.length < 2 || rawName.length > 80) {
        return res.status(400).json({ error: 'Name must be between 2 and 80 characters.' });
    }
    if (!EMAIL_REGEX.test(rawEmail) || rawEmail.length > 120) {
        return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (password.length < 6 || password.length > 128) {
        return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }

    try {
        const existing = db.prepare('SELECT id FROM students WHERE email = ?').get(rawEmail);
        if (existing) {
            return res.status(409).json({ error: 'An account with this email already exists.' });
        }

        const passwordHash = hashPassword(password);
        const createdAt = new Date().toISOString();

        const createStudentTx = db.transaction(() => {
            const info = db.prepare(`
                INSERT INTO students (name, email, password_hash, created_at)
                VALUES (?, ?, ?, ?)
            `).run(rawName, rawEmail, passwordHash, createdAt);

            const studentId = Number(info.lastInsertRowid);
            db.seedStudentProgress(studentId);
            return studentId;
        });

        const studentId = createStudentTx();
        const student = { id: studentId, name: rawName, email: rawEmail };

        setSessionCookie(res, student);
        return res.status(201).json({ student });
    } catch (err) {
        console.error('Error registering student:', err);
        return res.status(500).json({ error: 'Failed to create student account.' });
    }
});

/**
 * POST /api/auth/login
 */
router.post('/login', (req, res) => {
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!EMAIL_REGEX.test(rawEmail) || !password) {
        return res.status(400).json({ error: 'Email and password are required.' });
    }

    try {
        const row = db.prepare(`
            SELECT id, name, email, password_hash
            FROM students
            WHERE email = ?
        `).get(rawEmail);

        if (!row || !verifyPassword(password, row.password_hash)) {
            return res.status(401).json({ error: 'Invalid email or password.' });
        }

        // Ensure seeded progress exists for this student
        db.seedStudentProgress(row.id);

        const student = { id: row.id, name: row.name, email: row.email };
        setSessionCookie(res, student);
        return res.json({ student });
    } catch (err) {
        console.error('Error logging in:', err);
        return res.status(500).json({ error: 'Failed to sign in.' });
    }
});

/**
 * POST /api/auth/logout
 */
router.post('/logout', (req, res) => {
    clearSessionCookie(res);
    return res.json({ message: 'Signed out' });
});

/**
 * GET /api/auth/me
 */
router.get('/me', (req, res) => {
    if (!req.student) {
        return res.json({ authenticated: false, student: null });
    }

    // Verify the student still exists in SQLite
    const row = db.prepare('SELECT id, name, email FROM students WHERE id = ?').get(req.student.id);
    if (!row) {
        clearSessionCookie(res);
        return res.json({ authenticated: false, student: null });
    }

    return res.json({ authenticated: true, student: row });
});

module.exports = router;

