/**
 * CYBERLAB — Main Express Server
 * 
 * Entry point for CYBERLAB.
 * - Serves frontend static files
 * - Connects to SQLite database
 * - Exposes REST API endpoints under /api
 */

const express = require('express');
const path = require('path');

// Ensure database initializes and seeds tables on startup
require('./database');

const { parseSession } = require('./middleware/auth');
const authRoutes = require('./routes/auth');
const progressRoutes = require('./routes/progress');
const quizRoutes = require('./routes/quizzes');
const securityRoutes = require('./routes/security');

const app = express();
const PORT = process.env.PORT || 3000;

// 1. Core Middleware
// Parse incoming requests with JSON payloads (req.body)
app.use(express.json());
// Parse signed HttpOnly session cookie into req.student
app.use(parseSession);

// Serve static frontend files (index.html, css/, js/, assets/)
app.use(express.static(path.join(__dirname, '../frontend')));

// 2. Core API Endpoints

/**
 * GET /api/health
 * Health check endpoint to verify backend status
 */
app.get('/api/health', (req, res) => {
    res.json({
        status: 'ok',
        message: 'CYBERLAB backend is running'
    });
});

/**
 * GET /api/modules
 * Returns list of available learning modules
 */
app.get('/api/modules', (req, res) => {
    res.json({
        modules: [
            {
                id: 'cryptography',
                name: 'Cryptography'
            },
            {
                id: 'web-security',
                name: 'Web Security'
            },
            {
                id: 'networking',
                name: 'Networking'
            }
        ]
    });
});

// 3. Mount Modular API Routers
app.use('/api/auth', authRoutes);
app.use('/api/progress', progressRoutes);
app.use('/api/quizzes', quizRoutes);
app.use('/api/security', securityRoutes);

// 4. Fallback 404 handler for unmatched /api routes
app.all(/^\/api(\/.*)?$/, (req, res) => {
    res.status(404).json({ error: 'Endpoint not found' });
});

// 5. Global Error Handling Middleware
app.use((err, req, res, next) => {
    console.error('Unhandled server error:', err);
    res.status(500).json({ error: 'Internal server error' });
});

// Start the server if this file is run directly
if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`[CYBERLAB] Server running at http://localhost:${PORT}`);
        console.log(`[CYBERLAB] Frontend served from ${path.join(__dirname, '../frontend')}`);
        console.log(`[CYBERLAB] API endpoints available at http://localhost:${PORT}/api`);
    });
}

module.exports = app;

