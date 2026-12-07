/**
 * CYBERLAB - Cryptography Module (Member 2)
 * File: frontend/js/crypto.js
 *
 * Core cryptographic functions including Caesar Cipher encryption and decryption.
 * Designed to run in the browser client environment without external dependencies.
 */

/**
 * Validates and normalizes any integer shift key (positive, negative, or large)
 * to a standard alphabet offset between 0 and 25.
 *
 * Strict validation:
 * - Accepts integer numbers (e.g., 3, -5, 29).
 * - Accepts clean integer strings (e.g., "3", "-5").
 * - Rejects non-integers, floats (e.g., 3.5, "3.5"), and alphanumeric strings (e.g., "3abc").
 *
 * @param {number|string} shift - The shift key to normalize.
 * @returns {number} An integer in the range [0, 25].
 * @throws {TypeError} If the shift is not a valid integer.
 */
function normalizeShift(shift) {
    let num;

    if (typeof shift === 'number') {
        if (!Number.isSafeInteger(shift)) {
            throw new TypeError(`Invalid shift: "${shift}". Shift key must be a safe integer, not a float, NaN, or out-of-range integer.`);
        }
        num = shift;
    } else if (typeof shift === 'string') {
        const trimmed = shift.trim();
        // Strict regex match: optional leading minus followed only by digits
        if (!/^-?\d+$/.test(trimmed)) {
            throw new TypeError(`Invalid shift: "${shift}". Shift key must be a valid integer without decimals or extra characters.`);
        }
        num = Number(trimmed);
        if (!Number.isSafeInteger(num)) {
            throw new TypeError(`Invalid shift: "${shift}". Shift key exceeds JavaScript's exact safe integer range.`);
        }
    } else {
        throw new TypeError(`Invalid shift type. Expected an integer number or string, but received ${typeof shift}.`);
    }

    // Modulo arithmetic to handle negative numbers and values >= 26
    return ((num % 26) + 26) % 26;
}

/**
 * Shifts a single character by the given normalized offset.
 * Preserves uppercase, lowercase, and ignores non-alphabetic characters.
 *
 * @param {string} char - A single character string.
 * @param {number} normalizedShift - Shift offset between 0 and 25.
 * @returns {string} The shifted character.
 */
function shiftCharacter(char, normalizedShift) {
    const code = char.charCodeAt(0);

    // Uppercase letters: 'A' (65) to 'Z' (90)
    if (code >= 65 && code <= 90) {
        return String.fromCharCode(((code - 65 + normalizedShift) % 26) + 65);
    }

    // Lowercase letters: 'a' (97) to 'z' (122)
    if (code >= 97 && code <= 122) {
        return String.fromCharCode(((code - 97 + normalizedShift) % 26) + 97);
    }

    // Non-alphabetic characters (spaces, numbers, punctuation, symbols) are preserved
    return char;
}

/**
 * Encrypts a plaintext message using the Caesar Cipher.
 *
 * @param {string} text - The plaintext message to encrypt.
 * @param {number|string} shift - The integer shift key (supports positive, negative, and large shifts).
 * @returns {string} The resulting ciphertext.
 * @throws {TypeError} If text is not a string or shift is not an integer.
 */
function encryptCaesar(text, shift) {
    if (typeof text !== 'string') {
        throw new TypeError(`Invalid text: Expected a string to encrypt, but received ${typeof text}.`);
    }

    const shiftOffset = normalizeShift(shift);

    return text
        .split('')
        .map(char => shiftCharacter(char, shiftOffset))
        .join('');
}

/**
 * Decrypts a ciphertext message using the Caesar Cipher.
 * Decryption is the mathematical inverse of encryption (shifting backward).
 *
 * @param {string} cipherText - The ciphertext message to decrypt.
 * @param {number|string} shift - The original integer shift key used for encryption.
 * @returns {string} The decrypted plaintext.
 * @throws {TypeError} If cipherText is not a string or shift is not an integer.
 */
function decryptCaesar(cipherText, shift) {
    if (typeof cipherText !== 'string') {
        throw new TypeError(`Invalid cipherText: Expected a string to decrypt, but received ${typeof cipherText}.`);
    }

    // Validates the shift before negating
    const shiftOffset = normalizeShift(shift);
    const inverseShift = (26 - shiftOffset) % 26;

    return encryptCaesar(cipherText, inverseShift);
}

/**
 * Generates all 26 possible Caesar cipher plaintext candidates (shifts 0 through 25)
 * for a given ciphertext string.
 * Preserves case, spaces, numbers, and punctuation via decryptCaesar.
 *
 * @param {string} cipherText - The ciphertext message to brute-force.
 * @returns {Array<{shift: number, text: string}>} Array of 26 candidate decryptions (shifts 0..25).
 * @throws {TypeError} If cipherText is not a string.
 */
function bruteForceCaesar(cipherText) {
    if (typeof cipherText !== 'string') {
        throw new TypeError(`Invalid cipherText: Expected a string to brute-force, but received ${typeof cipherText}.`);
    }

    const candidates = [];
    for (let shift = 0; shift < 26; shift++) {
        candidates.push({
            shift,
            text: decryptCaesar(cipherText, shift)
        });
    }

    return candidates;
}

/**
 * Checks whether the browser Web Crypto API (crypto.subtle.digest) is available
 * in the current execution environment.
 *
 * @returns {boolean} True if crypto.subtle.digest is available, otherwise false.
 */
function isWebCryptoAvailable() {
    const cryptoApi = (typeof globalThis !== 'undefined' && globalThis.crypto) ||
                      (typeof window !== 'undefined' && window.crypto);

    return Boolean(cryptoApi && cryptoApi.subtle && typeof cryptoApi.subtle.digest === 'function');
}

/**
 * Generates a SHA-256 cryptographic hash digest for a given text string
 * using the standard browser Web Crypto API.
 *
 * @param {string} text - The input text to hash.
 * @returns {Promise<string>} A promise that resolves to a 64-character lowercase hex string.
 * @throws {TypeError} If text is not a string.
 * @throws {Error} If the Web Crypto API is not available in the current environment.
 */
async function generateSha256(text) {
    if (typeof text !== 'string') {
        throw new TypeError(`Invalid text: Expected a string to hash, but received ${typeof text}.`);
    }

    if (!isWebCryptoAvailable()) {
        throw new Error('Web Crypto API (crypto.subtle) is not available in this environment. SHA-256 requires a Secure Context (HTTPS or http://localhost).');
    }

    const cryptoApi = (typeof globalThis !== 'undefined' && globalThis.crypto) ||
                      (typeof window !== 'undefined' && window.crypto);

    const encoder = new TextEncoder();
    const data = encoder.encode(text);
    const hashBuffer = await cryptoApi.subtle.digest('SHA-256', data);

    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('').toLowerCase();
}

/**
 * Compares two 64-character hexadecimal SHA-256 digests and calculates the
 * avalanche effect metrics (character and bit divergence).
 *
 * @param {string} hash1 - The first 64-character hex digest.
 * @param {string} hash2 - The second 64-character hex digest.
 * @returns {Object} An object containing:
 *   - totalBits {number}: 256
 *   - differingBits {number}: Count of differing bits (0 - 256)
 *   - bitChangePercent {number}: Percentage of bits that changed (0 - 100)
 *   - differingHexChars {number}: Count of differing hex characters (0 - 64)
 *   - hexCharChangePercent {number}: Percentage of hex characters that changed (0 - 100)
 * @throws {TypeError} If either input is not a valid 64-character hexadecimal string.
 */
function calculateAvalancheDiff(hash1, hash2) {
    const hexPattern = /^[0-9a-fA-F]{64}$/;

    if (typeof hash1 !== 'string' || !hexPattern.test(hash1)) {
        throw new TypeError('Invalid hash1: Expected a 64-character hexadecimal SHA-256 digest string.');
    }

    if (typeof hash2 !== 'string' || !hexPattern.test(hash2)) {
        throw new TypeError('Invalid hash2: Expected a 64-character hexadecimal SHA-256 digest string.');
    }

    const h1 = hash1.toLowerCase();
    const h2 = hash2.toLowerCase();

    let differingHexChars = 0;
    let differingBits = 0;

    for (let i = 0; i < 64; i++) {
        if (h1[i] !== h2[i]) {
            differingHexChars++;
        }

        const nibble1 = parseInt(h1[i], 16);
        const nibble2 = parseInt(h2[i], 16);
        let xor = nibble1 ^ nibble2;

        // Count differing bits in this 4-bit nibble using bitwise operations
        while (xor > 0) {
            differingBits += (xor & 1);
            xor >>= 1;
        }
    }

    return {
        totalBits: 256,
        differingBits,
        bitChangePercent: (differingBits / 256) * 100,
        differingHexChars,
        hexCharChangePercent: (differingHexChars / 64) * 100
    };
}

// ---------------------------------------------------------------------------
// Environment Compatibility (Browser & Node.js)
// ---------------------------------------------------------------------------
// 1. Browser: Exposes functions via window.CryptoModule and globally for UI scripts.
// 2. Node.js: Exposes functions via module.exports for automated testing without DOM.
if (typeof window !== 'undefined') {
    window.CryptoModule = {
        normalizeShift,
        shiftCharacter,
        encryptCaesar,
        decryptCaesar,
        bruteForceCaesar,
        isWebCryptoAvailable,
        generateSha256,
        calculateAvalancheDiff
    };
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        normalizeShift,
        shiftCharacter,
        encryptCaesar,
        decryptCaesar,
        bruteForceCaesar,
        isWebCryptoAvailable,
        generateSha256,
        calculateAvalancheDiff
    };
}
