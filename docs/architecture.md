# CYBERLAB — System Architecture

## 1. Project Overview

CYBERLAB is an interactive cybersecurity learning playground designed to help students understand cybersecurity fundamentals through educational explanations, controlled demonstrations, simulations and quizzes.

The application contains three learning modules:

1. **Cryptography:** Caesar cipher, encryption, decryption and SHA-256 hashing.
2. **Web Security:** SQL injection and Cross-Site Scripting (XSS) demonstrations in a controlled environment.
3. **Networking:** IP addressing, ports, DNS, HTTP and TCP/IP fundamentals.

The application also includes a dashboard, quizzes and learning progress tracking.

## 2. Technology Stack

| Layer | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Node.js, Express.js |
| Database | SQLite |
| SQLite library | better-sqlite3 |
| Communication | Fetch API and JSON |
| Version control | Git and GitHub |

## 3. Architecture Pattern

CYBERLAB follows a simple client-server architecture.

### Frontend
The frontend is responsible for:
- Displaying the dashboard and navigation.
- Displaying learning modules and explanations.
- Running interactive learning activities.
- Displaying quizzes and results.
- Showing saved learning progress.

### Backend
The Express backend is responsible for:
- Serving the frontend files.
- Providing REST-style API endpoints.
- Retrieving quiz questions.
- Validating quiz submissions and calculating scores.
- Saving quiz attempts and updating progress.
- Supporting agreed module-specific backend demonstrations.

### Database
SQLite stores:
- Module completion status.
- Number of quiz attempts.
- Best quiz score.
- Individual quiz attempt history.

Express serves both the frontend and API through one local server.

## 4. Application Communication

1. The browser loads the frontend from the Express server.
2. JavaScript uses the Fetch API to request backend resources.
3. Express processes the request.
4. The backend reads or updates SQLite when persistence is required.
5. Express returns a JSON response.
6. The frontend updates the displayed information.

## 5. Module Design

### Cryptography
- Caesar cipher encryption and decryption.
- Explanation of encryption versus hashing.
- SHA-256 hashing demonstration.
- Input validation and test cases.

### Web Security
- Controlled SQL injection demonstration.
- Comparison with parameterized queries.
- Safe reflected XSS demonstration.
- Explanation of prevention techniques.

Intentionally vulnerable examples must remain isolated from the main application.

### Networking
- IP address and port concepts.
- DNS resolution demonstration.
- HTTP request and response structure.
- TCP handshake and TCP versus UDP.
- Controlled examples and sample data.

The networking module is an educational simulator, not a live network scanner or packet-capture application.

## 6. Database Design

The initial common database contains:

- `module_progress`
- `quiz_attempts`

The database is created automatically when the backend starts.

There are no user accounts in the initial project scope. Progress is stored locally for the single learner profile using the application.

## 7. Security Principles

- Validate incoming API data.
- Use parameterized SQL queries.
- Never expose correct quiz answers through quiz retrieval APIs.
- Render user-controlled content safely.
- Keep intentionally vulnerable demonstrations isolated.
- Do not test attacks against external websites or systems.

## 8. Deployment and Development

During development, the application runs locally through:

`http://localhost:3000`

The frontend and backend are served by the same Express application.

## 9. Project Limitations

CYBERLAB is an educational learning platform. It does not claim to provide production-grade penetration testing, live packet capture, external vulnerability scanning or real-world attack execution.

## 10. Conclusion

The architecture provides a simple and modular foundation for four-member collaborative development. Each member can develop an assigned module while following one shared application structure, backend, database and API contract.