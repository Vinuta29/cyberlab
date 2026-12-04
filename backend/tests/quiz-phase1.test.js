/**
 * CYBERLAB — Phase 1 Isolated Quiz Security & Persistence Tests
 *
 * Runs against an isolated temporary SQLite database in os.tmpdir() so
 * backend/cyberlab.db is never touched or modified.
 */

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const PORT = 3199;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'cyberlab-phase1-'));
const TEST_DB_PATH = path.join(TMP_DIR, 'test-cyberlab.db');

function waitForServer(proc) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Server startup timed out')), 8000);
        proc.stdout.on('data', (chunk) => {
            if (chunk.toString().includes('Server running')) {
                clearTimeout(timer);
                resolve();
            }
        });
        proc.stderr.on('data', (chunk) => {
            // Surface startup errors if process dies
            const msg = chunk.toString();
            if (msg.trim()) process.stderr.write(msg);
        });
        proc.on('exit', (code) => {
            clearTimeout(timer);
            reject(new Error(`Server exited early with code ${code}`));
        });
    });
}

async function runTests() {
    const serverProc = spawn('node', [path.join(__dirname, '../server.js')], {
        env: {
            ...process.env,
            PORT: String(PORT),
            CYBERLAB_DB_PATH: TEST_DB_PATH
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });

    try {
        await waitForServer(serverProc);

        // Helper for authenticated requests
        const postJson = (urlPath, body, cookie) =>
            fetch(`${BASE_URL}${urlPath}`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    ...(cookie ? { Cookie: cookie } : {})
                },
                body: JSON.stringify(body)
            });

        const getWithCookie = (urlPath, cookie) =>
            fetch(`${BASE_URL}${urlPath}`, {
                headers: cookie ? { Cookie: cookie } : {}
            });

        // 1. Guest submission returns 401
        const guestRes = await postJson('/api/quizzes/cryptography/attempts', {
            answers: [
                { questionId: 'crypto-q1', selectedIndex: 1 },
                { questionId: 'crypto-q2', selectedIndex: 2 },
                { questionId: 'crypto-q3', selectedIndex: 1 }
            ]
        });
        assert.strictEqual(guestRes.status, 401, 'Guest submission must return 401');

        // 9. GET /api/quizzes/:moduleId does NOT leak correctIndex or explanation
        const getQuizRes = await getWithCookie('/api/quizzes/cryptography');
        assert.strictEqual(getQuizRes.status, 200);
        const getQuizData = await getQuizRes.json();
        assert.strictEqual(getQuizData.questions.length, 3);
        for (const q of getQuizData.questions) {
            assert.strictEqual('correctIndex' in q, false, 'GET quiz must not expose correctIndex');
            assert.strictEqual('explanation' in q, false, 'GET quiz must not expose explanation');
        }

        // Register Student A and Student B
        const regARes = await postJson('/api/auth/register', {
            name: 'Student Alpha',
            email: 'alpha@test.edu',
            password: 'password123'
        });
        assert.strictEqual(regARes.status, 201);
        const cookieA = regARes.headers.get('set-cookie').split(';')[0];

        const regBRes = await postJson('/api/auth/register', {
            name: 'Student Beta',
            email: 'beta@test.edu',
            password: 'password123'
        });
        assert.strictEqual(regBRes.status, 201);
        const cookieB = regBRes.headers.get('set-cookie').split(';')[0];

        // 8. Invalid module ID returns 404
        const badModGet = await getWithCookie('/api/quizzes/unknown-module');
        assert.strictEqual(badModGet.status, 404);
        const badModPost = await postJson('/api/quizzes/unknown-module/attempts', { answers: [] }, cookieA);
        assert.strictEqual(badModPost.status, 404);

        // 3. Duplicate question IDs return 400
        const dupRes = await postJson('/api/quizzes/cryptography/attempts', {
            answers: [
                { questionId: 'crypto-q1', selectedIndex: 1 },
                { questionId: 'crypto-q1', selectedIndex: 1 },
                { questionId: 'crypto-q3', selectedIndex: 1 }
            ]
        }, cookieA);
        assert.strictEqual(dupRes.status, 400, 'Duplicate question IDs must return 400');

        // Incomplete submission returns 400
        const incompleteRes = await postJson('/api/quizzes/cryptography/attempts', {
            answers: [{ questionId: 'crypto-q1', selectedIndex: 1 }]
        }, cookieA);
        assert.strictEqual(incompleteRes.status, 400, 'Incomplete submission must return 400');

        // 4. Floating-point selectedIndex returns 400
        const floatRes = await postJson('/api/quizzes/cryptography/attempts', {
            answers: [
                { questionId: 'crypto-q1', selectedIndex: 1.5 },
                { questionId: 'crypto-q2', selectedIndex: 2 },
                { questionId: 'crypto-q3', selectedIndex: 1 }
            ]
        }, cookieA);
        assert.strictEqual(floatRes.status, 400, 'Floating-point selectedIndex must return 400');

        // 5. Negative selectedIndex returns 400
        const negRes = await postJson('/api/quizzes/cryptography/attempts', {
            answers: [
                { questionId: 'crypto-q1', selectedIndex: -1 },
                { questionId: 'crypto-q2', selectedIndex: 2 },
                { questionId: 'crypto-q3', selectedIndex: 1 }
            ]
        }, cookieA);
        assert.strictEqual(negRes.status, 400, 'Negative selectedIndex must return 400');

        // 6. Out-of-range selectedIndex returns 400
        const oorRes = await postJson('/api/quizzes/cryptography/attempts', {
            answers: [
                { questionId: 'crypto-q1', selectedIndex: 99 },
                { questionId: 'crypto-q2', selectedIndex: 2 },
                { questionId: 'crypto-q3', selectedIndex: 1 }
            ]
        }, cookieA);
        assert.strictEqual(oorRes.status, 400, 'Out-of-range selectedIndex must return 400');

        // 7. Unknown question ID returns 400
        const unknownQRes = await postJson('/api/quizzes/cryptography/attempts', {
            answers: [
                { questionId: 'net-q1', selectedIndex: 1 },
                { questionId: 'crypto-q2', selectedIndex: 2 },
                { questionId: 'crypto-q3', selectedIndex: 1 }
            ]
        }, cookieA);
        assert.strictEqual(unknownQRes.status, 400, 'Unknown/cross-module questionId must return 400');

        // 2 & 10. Valid authenticated submission returns 201 + server-calculated score + explanations
        // (Include a spoofed client score to prove server ignores it!)
        const validRes = await postJson('/api/quizzes/cryptography/attempts', {
            score: 999,
            answers: [
                { questionId: 'crypto-q1', selectedIndex: 0 }, // incorrect (correctIndex: 1)
                { questionId: 'crypto-q2', selectedIndex: 2 }, // correct
                { questionId: 'crypto-q3', selectedIndex: 1 }  // correct
            ]
        }, cookieA);
        assert.strictEqual(validRes.status, 201, 'Valid authenticated submission must return 201');
        const validData = await validRes.json();
        assert.strictEqual(validData.score, 2);
        assert.strictEqual(validData.totalQuestions, 3);
        assert.strictEqual(validData.percentage, 67);
        assert.strictEqual(Array.isArray(validData.feedback), true);
        assert.strictEqual(validData.feedback.length, 3);
        assert.strictEqual(validData.feedback[0].questionId, 'crypto-q1');
        assert.strictEqual(validData.feedback[0].correct, false);
        assert.strictEqual(validData.feedback[0].correctIndex, 1);
        assert.ok(validData.feedback[0].correctAnswer.length > 0);
        assert.ok(validData.feedback[0].explanation.length > 0);
        assert.strictEqual(validData.feedback[1].correct, true);

        // 11. Quiz attempts are persisted for Student A
        const progARes = await getWithCookie('/api/progress/cryptography', cookieA);
        assert.strictEqual(progARes.status, 200);
        const progA = await progARes.json();
        assert.strictEqual(progA.attemptsCount, 1);
        assert.strictEqual(progA.bestScore, 2);

        // 12. Student B remains isolated (0 attempts, 0 bestScore)
        const progBRes = await getWithCookie('/api/progress/cryptography', cookieB);
        assert.strictEqual(progBRes.status, 200);
        const progB = await progBRes.json();
        assert.strictEqual(progB.attemptsCount, 0);
        assert.strictEqual(progB.bestScore, 0);

        console.log('ALL 12 PHASE 1 QUIZ & ISOLATION TESTS PASSED');
    } finally {
        if (serverProc.exitCode === null) {
            await new Promise((resolve) => {
                serverProc.once('exit', resolve);
                serverProc.kill();
            });
        }
        fs.rmSync(TMP_DIR, { recursive: true, force: true });
    }
}

runTests().catch((err) => {
    console.error('TEST FAILURE:', err);
    process.exit(1);
});
