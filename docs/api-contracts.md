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
    }
  ]
}
```

Example response:

```json
{
  "moduleId": "networking",
  "score": 1,
  "totalQuestions": 1,
  "percentage": 100
}
```

The backend must:
1. Validate the module ID.
2. Validate submitted question IDs and answer selections.
3. Calculate the score using the server-side answer key.
4. Save the attempt.
5. Update the module's attempt count and best score.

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
- `404` — Unknown module or endpoint.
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