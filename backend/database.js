/**
 * CYBERLAB — Shared Database Configuration & Schema
 * 
 * Uses better-sqlite3 for synchronous, high-performance SQLite operations.
 * Auto-creates the database file and initializes tables if they don't exist.
 */

const Database = require('better-sqlite3');
const path = require('path');

// Target database file: backend/cyberlab.db
const DB_PATH = path.join(__dirname, 'cyberlab.db');

// Connect to SQLite database (file is created automatically if missing)
const db = new Database(DB_PATH);

// CRITICAL: SQLite disables foreign keys by default. We must enable them explicitly.
db.pragma('foreign_keys = ON');

/**
 * Initialize database schema:
 * 1. module_progress: Tracks learning progress per module.
 * 2. quiz_attempts: Tracks every submitted quiz attempt.
 */
function initDatabase() {
    // 1. Create module_progress table
    db.exec(`
        CREATE TABLE IF NOT EXISTS module_progress (
            module_id TEXT PRIMARY KEY,
            completed INTEGER NOT NULL DEFAULT 0
                CHECK (completed IN (0, 1)),
            attempts_count INTEGER NOT NULL DEFAULT 0
                CHECK (attempts_count >= 0),
            best_score INTEGER NOT NULL DEFAULT 0
                CHECK (best_score >= 0),
            updated_at TEXT NOT NULL
        );
    `);

    // 2. Create quiz_attempts table
    db.exec(`
        CREATE TABLE IF NOT EXISTS quiz_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            module_id TEXT NOT NULL,
            score INTEGER NOT NULL CHECK (score >= 0),
            total_questions INTEGER NOT NULL
                CHECK (total_questions > 0),
            attempted_at TEXT NOT NULL,
            FOREIGN KEY (module_id)
                REFERENCES module_progress(module_id),
            CHECK (score <= total_questions)
        );
    `);

    // 3. Seed initial records using INSERT OR IGNORE so restarts don't overwrite progress
    const now = new Date().toISOString();
    const seedModules = ['cryptography', 'web-security', 'networking'];

    const insertProgressStmt = db.prepare(`
        INSERT OR IGNORE INTO module_progress (
            module_id,
            completed,
            attempts_count,
            best_score,
            updated_at
        ) VALUES (?, 0, 0, 0, ?)
    `);

    const seedTransaction = db.transaction((modules) => {
        for (const moduleId of modules) {
            insertProgressStmt.run(moduleId, now);
        }
    });

    seedTransaction(seedModules);
}

// Execute schema creation & seeding immediately on import
initDatabase();

module.exports = db;

