# CYBERLAB — Database Schema

## 1. Database Configuration

Database engine: SQLite

Node.js library: better-sqlite3

Database file: `backend/cyberlab.db`

The database file is generated automatically when the backend starts. It must not be committed to GitHub.

The initial application uses one local learner profile and does not require user registration or login.

## 2. Table: module_progress

Purpose: Stores the learner's overall progress for each learning module.

| Column | Data type | Constraint |
|---|---|---|
| module_id | TEXT | PRIMARY KEY |
| completed | INTEGER | NOT NULL, DEFAULT 0 |
| attempts_count | INTEGER | NOT NULL, DEFAULT 0 |
| best_score | INTEGER | NOT NULL, DEFAULT 0 |
| updated_at | TEXT | NOT NULL |

Allowed module identifiers:

- cryptography
- web-security
- networking

The `completed` field uses 0 for incomplete and 1 for complete.

## 3. Table: quiz_attempts

Purpose: Stores individual quiz submissions.

| Column | Data type | Constraint |
|---|---|---|
| id | INTEGER | PRIMARY KEY AUTOINCREMENT |
| module_id | TEXT | NOT NULL, FOREIGN KEY |
| score | INTEGER | NOT NULL |
| total_questions | INTEGER | NOT NULL |
| attempted_at | TEXT | NOT NULL |

Each attempt belongs to one learning module.

## 4. Relationship

One module has one progress record and can have multiple quiz attempts.

`module_progress.module_id` is referenced by `quiz_attempts.module_id`.

## 5. SQL Schema

```sql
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
```

## 6. Initial Module Records

The backend should automatically create these three records when the database is initialised:

- cryptography
- web-security
- networking

Use `INSERT OR IGNORE` so restarting the server does not reset existing progress.

## 7. Database Rules

1. Use parameterized SQL queries.
2. Validate module IDs before database operations.
3. Store timestamps in ISO 8601 format.
4. Update attempt count and best score when a quiz attempt is saved.
5. Do not store passwords or sensitive personal information.
6. Do not commit SQLite database files to Git.
7. Use one shared database for all modules.