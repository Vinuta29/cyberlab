/**
 * CYBERLAB — Shared Database Configuration & Schema
 *
 * Uses better-sqlite3 for synchronous SQLite operations.
 * Auto-creates the database file, migrates legacy single-user tables if needed,
 * and initializes student-scoped tables.
 */

const Database = require('better-sqlite3');
const path = require('path');

const DB_PATH = process.env.CYBERLAB_DB_PATH || path.join(__dirname, 'cyberlab.db');
const db = new Database(DB_PATH);

// SQLite disables foreign keys by default; enable explicitly.
db.pragma('foreign_keys = ON');

const SEED_MODULES = ['cryptography', 'web-security', 'networking'];

/**
 * Initialize or migrate database schema:
 * 1. students: Registered student accounts.
 * 2. module_progress: Per-student learning progress for each module.
 * 3. quiz_attempts: Per-student quiz attempt history.
 */
function initDatabase() {
    // 1. Create students table
    db.exec(`
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
    `);

    // Check if an older single-user module_progress table exists without student_id
    const progressCols = db.prepare(`PRAGMA table_info(module_progress)`).all();
    const hasLegacyProgress = progressCols.length > 0 && !progressCols.some(c => c.name === 'student_id');

    if (hasLegacyProgress) {
        db.pragma('foreign_keys = OFF');
        db.exec(`
            DROP TABLE IF EXISTS quiz_attempts;
            DROP TABLE IF EXISTS module_progress;
        `);
        db.pragma('foreign_keys = ON');
    }

    // 2. Create student-scoped module_progress table
    db.exec(`
        CREATE TABLE IF NOT EXISTS module_progress (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            module_id TEXT NOT NULL,
            completed INTEGER NOT NULL DEFAULT 0
                CHECK (completed IN (0, 1)),
            attempts_count INTEGER NOT NULL DEFAULT 0
                CHECK (attempts_count >= 0),
            best_score INTEGER NOT NULL DEFAULT 0
                CHECK (best_score >= 0),
            updated_at TEXT NOT NULL,
            UNIQUE (student_id, module_id),
            FOREIGN KEY (student_id)
                REFERENCES students(id) ON DELETE CASCADE
        );
    `);

    // 3. Create student-scoped quiz_attempts table
    db.exec(`
        CREATE TABLE IF NOT EXISTS quiz_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            module_id TEXT NOT NULL,
            score INTEGER NOT NULL CHECK (score >= 0),
            total_questions INTEGER NOT NULL
                CHECK (total_questions > 0),
            attempted_at TEXT NOT NULL,
            FOREIGN KEY (student_id)
                REFERENCES students(id) ON DELETE CASCADE,
            FOREIGN KEY (student_id, module_id)
                REFERENCES module_progress(student_id, module_id) ON DELETE CASCADE,
            CHECK (score <= total_questions)
        );
    `);
}

/**
 * Seed initial module_progress rows for a newly registered student.
 */
function seedStudentProgress(studentId) {
    const now = new Date().toISOString();
    const insertStmt = db.prepare(`
        INSERT OR IGNORE INTO module_progress (
            student_id,
            module_id,
            completed,
            attempts_count,
            best_score,
            updated_at
        ) VALUES (?, ?, 0, 0, 0, ?)
    `);

    const seedTx = db.transaction((id) => {
        for (const moduleId of SEED_MODULES) {
            insertStmt.run(id, moduleId, now);
        }
    });

    seedTx(studentId);
}

initDatabase();

db.seedStudentProgress = seedStudentProgress;
module.exports = db;
