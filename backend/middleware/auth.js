/**
 * CYBERLAB — Authentication Middleware & Crypto Helpers
 *
 * Uses Node's built-in crypto module (zero external dependencies):
 * - Password hashing: crypto.scryptSync with per-user 16-byte salt
 * - Session tokens: HMAC-SHA256 signed payload stored in an HttpOnly cookie
 */

const crypto = require('crypto');

const COOKIE_NAME = 'cyberlab_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const SESSION_SECRET = process.env.SESSION_SECRET || 'cyberlab-local-dev-secret-key';

/**
 * Hash a plaintext password with a random 16-byte salt using scrypt.
 */
function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(password, salt, 64).toString('hex');
    return `${salt}:${derived}`;
}

/**
 * Verify a plaintext password against a stored "salt:hash" string.
 */
function verifyPassword(password, storedHash) {
    if (typeof storedHash !== 'string' || !storedHash.includes(':')) {
        return false;
    }
    const [salt, expectedHex] = storedHash.split(':');
    if (!salt || !expectedHex) return false;

    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;

    return crypto.timingSafeEqual(derived, expected);
}

/**
 * Sign a session payload into "<base64url>.<hmac-base64url>".
 */
function signSessionToken(student) {
    const payload = {
        id: student.id,
        name: student.name,
        email: student.email,
        exp: Date.now() + SESSION_TTL_MS
    };
    const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
    return `${encoded}.${sig}`;
}

/**
 * Verify and decode a signed session token. Returns null if invalid or expired.
 */
function verifySessionToken(token) {
    if (typeof token !== 'string' || !token.includes('.')) return null;

    const parts = token.split('.');
    if (parts.length !== 2) return null;

    const [encoded, sig] = parts;
    const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');

    const sigBuf = Buffer.from(sig, 'utf8');
    const expectedBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
        return null;
    }

    try {
        const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
        if (!payload || typeof payload.id !== 'number' || typeof payload.exp !== 'number') {
            return null;
        }
        if (Date.now() > payload.exp) {
            return null;
        }
        return {
            id: payload.id,
            name: payload.name,
            email: payload.email
        };
    } catch (_) {
        return null;
    }
}

/**
 * Parse cookies from req.headers.cookie without extra dependencies.
 */
function parseCookies(cookieHeader) {
    const cookies = {};
    if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;

    cookieHeader.split(';').forEach((part) => {
        const idx = part.indexOf('=');
        if (idx === -1) return;
        const key = part.slice(0, idx).trim();
        const val = part.slice(idx + 1).trim();
        if (key) {
            try {
                cookies[key] = decodeURIComponent(val);
            } catch (_) {
                cookies[key] = val;
            }
        }
    });
    return cookies;
}

/**
 * Set the signed HttpOnly session cookie on the response.
 */
function setSessionCookie(res, student) {
    const token = signSessionToken(student);
    const maxAgeSec = Math.floor(SESSION_TTL_MS / 1000);
    const flags = [
        `${COOKIE_NAME}=${encodeURIComponent(token)}`,
        'HttpOnly',
        'Path=/',
        'SameSite=Lax',
        `Max-Age=${maxAgeSec}`
    ];
    if (process.env.NODE_ENV === 'production') {
        flags.push('Secure');
    }
    res.setHeader('Set-Cookie', flags.join('; '));
}

/**
 * Clear the session cookie.
 */
function clearSessionCookie(res) {
    res.setHeader('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0`);
}

/**
 * Express middleware: attaches req.student if a valid session cookie is present.
 */
function parseSession(req, res, next) {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[COOKIE_NAME];
    req.student = token ? verifySessionToken(token) : null;
    next();
}

/**
 * Express middleware: rejects unauthenticated requests with HTTP 401.
 */
function requireAuth(req, res, next) {
    if (!req.student) {
        return res.status(401).json({ error: 'Authentication required. Please sign in.' });
    }
    next();
}

module.exports = {
    hashPassword,
    verifyPassword,
    setSessionCookie,
    clearSessionCookie,
    parseSession,
    requireAuth
};

