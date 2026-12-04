# CYBERLAB — API Contracts

## 1. General Conventions

Base URL:

`http://localhost:3000/api`

Communication format: JSON.

HTTP methods used: GET, POST and PUT.

Agreed module identifiers:

- `cryptography`
- `web-security`
- `networking`

All members must use these exact identifiers.

## 2. Health Check

**GET** `/health`

Purpose: Verify that the backend is running.

Example response:

```json
{
  "status": "ok",
  "message": "CYBERLAB backend is running"
}
```

## 3. List Modules

**GET** `/modules`

Example response:

```json
{
  "modules": [
    {
      "id": "cryptography",
      "name": "Cryptography"
    },
    {
      "id": "web-security",
      "name": "Web Security"
    },
    {
      "id": "networking",
      "name": "Networking"
    }
  ]
}
```

## 4. Retrieve All Progress

**GET** `/progress`

Example response:

```json
{
  "progress": [
    {
      "moduleId": "networking",
      "completed": false,
      "attemptsCount": 2,
      "bestScore": 4,
      "updatedAt": "2026-11-22T10:00:00.000Z"
    }
  ]
}
```

The `completed` field must be a Boolean.

## 5. Retrieve Module Progress

**GET** `/progress/:moduleId`

Example: `/progress/networking`

Returns the progress for the requested module.

Invalid module IDs return HTTP 404.

## 6. Mark Module Complete

**PUT** `/progress/:moduleId/complete`

Purpose: Mark the requested module as completed.

Example response:

```json
{
  "moduleId": "networking",
  "completed": true
}
```

## 7. Retrieve Quiz Questions

**GET** `/quizzes/:moduleId`

Example: `/quizzes/networking`

Example response:

```json
{
  "moduleId": "networking",
  "questions": [
    {
      "id": "net-q1",
      "question": "What does DNS primarily do?",
      "options": [
        "Encrypts files",
        "Translates domain names into IP addresses",
        "Blocks network traffic",
        "Stores passwords"
      ]
    }
  ]
}
```

Correct answers must remain on the backend and must never be included in this response.

## 8. Submit Quiz Attempt

**POST** `/quizzes/:moduleId/attempts`

Example request:

```json
{
  "answers": [
    {
      "questionId": "net-q1",
      "selectedIndex": 1
    },
    {
      "questionId": "net-q2",
      "selectedIndex": 3
    },
    {
      "questionId": "net-q3",
      "selectedIndex": 1
    },
    {
      "questionId": "net-q4",
      "selectedIndex": 2
    }
  ]
}
```

Example response (`201 Created`, requires authenticated student session):

```json
{
  "moduleId": "networking",
  "score": 4,
  "totalQuestions": 4,
  "percentage": 100,
  "feedback": [
    {
      "questionId": "net-q1",
      "correct": true,
      "selectedIndex": 1,
      "correctIndex": 1,
      "correctAnswer": "Translates human-readable domain names into machine-readable IP addresses",
      "explanation": "DNS translates human-friendly domain names into the IP addresses that routers use to forward packets."
    },
    {
      "questionId": "net-q2",
      "correct": true,
      "selectedIndex": 3,
      "correctIndex": 3,
      "correctAnswer": "Port 443",
      "explanation": "HTTPS uses Port 443 with TLS encryption, whereas unencrypted HTTP uses Port 80."
    },
    {
      "questionId": "net-q3",
      "correct": true,
      "selectedIndex": 1,
      "correctIndex": 1,
      "correctAnswer": "SYN -> SYN-ACK -> ACK",
      "explanation": "TCP establishes a connection using SYN (Client->Server), SYN-ACK (Server->Client), and ACK (Client->Server)."
    },
    {
      "questionId": "net-q4",
      "correct": true,
      "selectedIndex": 2,
      "correctIndex": 2,
      "correctAnswer": "UDP prioritizes low latency and speed over guaranteed packet delivery",
      "explanation": "UDP avoids connection-handshake and retransmission delays to deliver lower latency for real-time traffic."
    }
  ]
}
```

The backend must:
1. Require an authenticated student session (`401` if unauthenticated).
2. Validate the module ID (`404` if invalid).
3. Require a complete `answers` array with unique, valid `questionId`s belonging to the module and integer `selectedIndex` values within range (`400` otherwise).
4. Calculate the score using the server-side answer key (never trust client-supplied scores).
5. Save the attempt and update the student's attempt count and best score inside an atomic SQLite transaction.

The frontend must not submit a trusted score.

## 9. Error Response Format

Example:

```json
{
  "error": "Invalid module ID"
}
```

Expected status codes:

- `200` — Successful request.
- `201` — Quiz attempt successfully created.
- `400` — Invalid request data.
- `401` — Authentication required.
- `404` — Unknown module or endpoint.
- `409` — Duplicate registration email.
- `500` — Unexpected server error.

## 10. Ownership and Integration

| API area | Responsible member |
|---|---|
| Health and module listing | Member 4 |
| Progress APIs | Member 4 |
| Shared quiz APIs and scoring | Member 4, coordinated with Member 1 |
| Quiz content | Each module owner |
| Security-specific demonstration APIs | Member 3, coordinated with Member 4 |

Security-specific endpoints must be agreed between Members 3 and 4 before implementation.

Cryptography and networking simulations do not need separate backend APIs unless the team identifies a genuine persistence or processing requirement.

## 11. Integration Rules

- Do not independently rename agreed API endpoints.
- Keep module IDs consistent.
- Do not expose correct quiz answers.
- Do not duplicate shared progress or quiz APIs.
- Discuss changes to shared API contracts before implementation.