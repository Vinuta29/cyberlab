/**
 * CYBERLAB — Cryptography Lab Controller
 * Author: Member 2 (Cryptography)
 * File: frontend/crypto-demo.js
 *
 * Drives interactive experiments for Caesar Cipher, SHA-256 Hashing,
 * and Avalanche Effect analysis using the core algorithms in frontend/js/crypto.js.
 * Provides dynamic educational feedback and a 15-question Knowledge Quiz
 * organized into Beginner, Intermediate, and Challenge tiers.
 */

document.addEventListener('DOMContentLoaded', () => {
    const cryptoModule = window.CryptoModule;

    if (!cryptoModule) {
        console.error('CryptoModule is missing. Ensure frontend/js/crypto.js is loaded prior to crypto-demo.js.');
        return;
    }

    // -------------------------------------------------------------------------
    // Utilities: Escape HTML, Alerts, and Clipboard helper
    // -------------------------------------------------------------------------
    function escapeHtml(str) {
        if (!str) return '';
        return str
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    function showAlert(elementId, message) {
        const alertEl = document.getElementById(elementId);
        if (!alertEl) return;
        if (message) {
            alertEl.textContent = message;
            alertEl.classList.add('visible');
        } else {
            alertEl.textContent = '';
            alertEl.classList.remove('visible');
        }
    }

    async function copyToClipboard(text, buttonElement) {
        if (!text || text === '-' || text === 'Result will appear here...' || text.startsWith('Input modified')) return;
        try {
            await navigator.clipboard.writeText(text);
            const originalText = buttonElement.textContent;
            buttonElement.textContent = 'Copied!';
            buttonElement.classList.add('copied');
            setTimeout(() => {
                buttonElement.textContent = originalText;
                buttonElement.classList.remove('copied');
            }, 1800);
        } catch {
            // Fallback for non-secure contexts
            const textarea = document.createElement('textarea');
            textarea.value = text;
            textarea.style.position = 'fixed';
            textarea.style.opacity = '0';
            document.body.appendChild(textarea);
            textarea.select();
            document.execCommand('copy');
            document.body.removeChild(textarea);

            const originalText = buttonElement.textContent;
            buttonElement.textContent = 'Copied!';
            buttonElement.classList.add('copied');
            setTimeout(() => {
                buttonElement.textContent = originalText;
                buttonElement.classList.remove('copied');
            }, 1800);
        }
    }

    // -------------------------------------------------------------------------
    // 1. Caesar Cipher Controls & Dynamic Feedback
    // -------------------------------------------------------------------------
    const caesarTextInput = document.getElementById('caesar-text');
    const caesarShiftInput = document.getElementById('caesar-shift');
    const caesarResultEl = document.getElementById('caesar-result');
    const caesarCharCount = document.getElementById('caesar-char-count');
    const btnCaesarEncrypt = document.getElementById('btn-caesar-encrypt');
    const btnCaesarDecrypt = document.getElementById('btn-caesar-decrypt');
    const btnCaesarSwap = document.getElementById('btn-caesar-swap');
    const btnCaesarCopy = document.getElementById('btn-caesar-copy');

    function updateCaesarCharCount() {
        if (caesarCharCount && caesarTextInput) {
            caesarCharCount.textContent = `${caesarTextInput.value.length} characters`;
        }
    }

    function updateCaesarFeedback(text, rawShift, result, isEncrypt) {
        const feedbackEl = document.getElementById('caesar-feedback-body');
        if (!feedbackEl) return;

        const parsedShift = Number(rawShift);
        const normalized = ((parsedShift % 26) + 26) % 26;
        const effectiveShift = isEncrypt ? normalized : (26 - normalized) % 26;

        let shiftDesc = '';
        if (isEncrypt) {
            if (parsedShift === normalized) {
                shiftDesc = `Encrypted plaintext (original message) using forward shift <strong>+${parsedShift}</strong> (${parsedShift} position${parsedShift === 1 ? '' : 's'} along the English alphabet).`;
            } else if (parsedShift < 0) {
                shiftDesc = `Negative shift key <strong>${parsedShift}</strong> applied a backward shift, which is mathematically equivalent to a forward shift of <strong>+${normalized}</strong> (mod 26).`;
            } else {
                shiftDesc = `Large shift key <strong>${parsedShift}</strong> completed ${(parsedShift / 26) | 0} full cycle${((parsedShift / 26) | 0) === 1 ? '' : 's'} around the alphabet and was normalized to an effective shift of <strong>+${normalized}</strong> (${parsedShift} mod 26 = ${normalized}).`;
            }
        } else {
            shiftDesc = `Decrypted ciphertext (scrambled message) using shift key <strong>${parsedShift}</strong>. Decryption is the exact inverse of encryption: shifting backward by ${normalized} positions (effective forward offset: <strong>+${effectiveShift}</strong>).`;
        }

        // Extract real character mappings (up to 6 unique alphabetic characters)
        const mappings = [];
        const seenChars = new Set();
        let hasWrapped = false;
        const wrappedExamples = [];

        for (let i = 0; i < text.length && mappings.length < 6; i++) {
            const inChar = text[i];
            const outChar = result[i];
            const code = inChar.charCodeAt(0);

            const isUpper = code >= 65 && code <= 90;
            const isLower = code >= 97 && code <= 122;

            if ((isUpper || isLower) && !seenChars.has(inChar)) {
                seenChars.add(inChar);
                mappings.push({ from: inChar, to: outChar });

                const base = isUpper ? 65 : 97;
                const pos = code - base;
                if (pos + effectiveShift >= 26) {
                    hasWrapped = true;
                    if (wrappedExamples.length < 3) {
                        wrappedExamples.push(`'${inChar}' &rarr; '${outChar}'`);
                    }
                }
            }
        }

        const mappingHtml = mappings.length > 0
            ? `<div class="mapping-chips-container">
                 ${mappings.map(m => `<span class="map-chip">'${escapeHtml(m.from)}' &rarr; '${escapeHtml(m.to)}'</span>`).join('')}
               </div>`
            : `<p style="color: var(--text-muted); font-size: 0.85rem;">(No alphabetic letters were present in the message to shift.)</p>`;

        let wrapHtml = '';
        if (hasWrapped) {
            wrapHtml = `
                <div class="wrap-notice">
                    <span>&bull;</span>
                    <div>
                        <strong>Alphabet Boundary Wrapping Occurred:</strong>
                        Letters near the end of the alphabet advanced past 'Z' (or 'z') and cycled back to 'A' (or 'a') using modular arithmetic: \\((P + k) \\pmod{26}\\).
                        Examples: ${wrappedExamples.join(', ')}. Spaces, punctuation, and numbers remained untouched.
                    </div>
                </div>`;
        } else if (mappings.length > 0) {
            wrapHtml = `
                <p style="font-size: 0.85rem; color: var(--text-muted); margin-top: 6px;">
                    All shifted letters in this sample stayed within the standard alphabet range without needing to wrap past 'Z' back to 'A'.
                </p>`;
        }

        feedbackEl.innerHTML = `
            <p>${shiftDesc}</p>
            <p style="margin-top: 6px;"><strong>Sample Character Transformations:</strong></p>
            ${mappingHtml}
            ${wrapHtml}
        `;
    }

    function processCaesar(isEncrypt) {
        showAlert('caesar-error', null);
        const text = caesarTextInput.value;
        const shiftVal = caesarShiftInput.value;

        if (text === '') {
            showAlert('caesar-error', 'Please enter a message to process.');
            return;
        }

        try {
            const result = isEncrypt
                ? cryptoModule.encryptCaesar(text, shiftVal)
                : cryptoModule.decryptCaesar(text, shiftVal);

            caesarResultEl.textContent = result;
            updateCaesarFeedback(text, shiftVal, result, isEncrypt);
        } catch (err) {
            showAlert('caesar-error', err.message || 'Invalid shift value or message.');
        }
    }

    btnCaesarEncrypt?.addEventListener('click', () => processCaesar(true));
    btnCaesarDecrypt?.addEventListener('click', () => processCaesar(false));

    btnCaesarSwap?.addEventListener('click', () => {
        const currentOutput = caesarResultEl.textContent;
        if (currentOutput && currentOutput !== 'Result will appear here...') {
            caesarTextInput.value = currentOutput;
            updateCaesarCharCount();
            showAlert('caesar-error', null);
            processCaesar(false);
        }
    });

    btnCaesarCopy?.addEventListener('click', () => {
        copyToClipboard(caesarResultEl.textContent, btnCaesarCopy);
    });

    caesarTextInput?.addEventListener('input', updateCaesarCharCount);

    // Caesar Shift Presets
    document.querySelectorAll('[data-caesar-shift]').forEach(btn => {
        btn.addEventListener('click', () => {
            const shift = btn.getAttribute('data-caesar-shift');
            caesarShiftInput.value = shift;
            processCaesar(true);
        });
    });

    // Caesar Text Presets
    document.querySelectorAll('[data-caesar-text]').forEach(btn => {
        btn.addEventListener('click', () => {
            caesarTextInput.value = btn.getAttribute('data-caesar-text');
            updateCaesarCharCount();
            processCaesar(true);
        });
    });

    // -------------------------------------------------------------------------
    // 2. SHA-256 Hashing Controls & Dynamic Feedback
    // -------------------------------------------------------------------------
    const sha256TextInput = document.getElementById('sha256-text');
    const sha256ResultEl = document.getElementById('sha256-result');
    const sha256CharCount = document.getElementById('sha256-char-count');
    const btnSha256Hash = document.getElementById('btn-sha256-hash');
    const btnSha256Copy = document.getElementById('btn-sha256-copy');
    const btnSha256Lowercase = document.getElementById('btn-sha256-lowercase');
    const btnSha256Capitalize = document.getElementById('btn-sha256-capitalize');

    // Tracks the exact text that produced the currently displayed hash
    let lastHashedSha256Input = null;
    let currentSha256RequestId = 0;

    function getUtf8ByteLength(str) {
        return new TextEncoder().encode(str).length;
    }

    function updateSha256CharCount() {
        if (sha256CharCount && sha256TextInput) {
            const val = sha256TextInput.value;
            const charLen = val.length;
            const byteLen = getUtf8ByteLength(val);
            sha256CharCount.textContent = `${charLen} character${charLen === 1 ? '' : 's'} (${byteLen} byte${byteLen === 1 ? '' : 's'})`;
        }
    }

    function formatInputSnippet(text, maxLen = 36) {
        if (text === '') {
            return '<em style="color: var(--text-muted);">&lt;empty string&gt;</em>';
        }
        const isTruncated = text.length > maxLen;
        const sliceText = isTruncated ? text.slice(0, maxLen) : text;
        let escaped = escapeHtml(sliceText);

        escaped = escaped
            .replace(/\r\n/g, '<span class="ws-char">\\r\\n</span>\n')
            .replace(/\n/g, '<span class="ws-char">\\n</span>\n')
            .replace(/\t/g, '<span class="ws-char">\\t</span>');

        return isTruncated ? escaped + '...' : escaped;
    }

    function markSha256Stale() {
        updateSha256CharCount();

        // If input text has changed from the last computed hash, invalidate the old display
        if (sha256TextInput.value !== lastHashedSha256Input) {
            sha256ResultEl.classList.add('stale');
            sha256ResultEl.textContent = 'Input modified — click "Compute SHA-256 Hash" to calculate digest';

            const feedbackEl = document.getElementById('sha256-feedback-body');
            if (feedbackEl) {
                const val = sha256TextInput.value;
                const charLen = val.length;
                const byteLen = getUtf8ByteLength(val);
                feedbackEl.innerHTML = `
                    <p style="color: var(--text-muted); font-style: italic;">
                        The input text has been modified (${charLen} character${charLen === 1 ? '' : 's'}, ${byteLen} UTF-8 byte${byteLen === 1 ? '' : 's'}). Click <strong>Compute SHA-256 Hash</strong> to generate the updated 256-bit digest and educational breakdown.
                    </p>
                `;
            }
        }
    }

    function updateSha256Feedback(text, hash) {
        const feedbackEl = document.getElementById('sha256-feedback-body');
        if (!feedbackEl) return;

        const charLen = text.length;
        const byteLen = getUtf8ByteLength(text);
        const snippet = formatInputSnippet(text, 36);

        feedbackEl.innerHTML = `
            <p>
                The 64-character hexadecimal digest displayed above is the <strong>deterministic cryptographic fingerprint</strong> computed exclusively for your current input:
                <code>"${snippet}"</code> (${charLen} character${charLen === 1 ? '' : 's'}, ${byteLen} UTF-8 byte${byteLen === 1 ? '' : 's'}).
            </p>
            <p>
                <strong>Fixed-Length & One-Way (Pre-Image Resistance):</strong> Whether your input is empty, a single word, or an entire document, SHA-256 consistently produces exactly <strong>256 bits (32 bytes = 64 hexadecimal characters)</strong>. Because cryptographic hashing is one-way (not encryption), it is mathematically infeasible to decrypt or reverse this digest to recover your original message.
            </p>
            <div class="wrap-notice" style="border-color: rgba(16, 185, 129, 0.25); background: rgba(16, 185, 129, 0.08);">
                <span>&bull;</span>
                <div>
                    <strong style="color: var(--accent-emerald);">Interactive Learning Tip:</strong>
                    Change just a single character (e.g. modify capitalization, add a period, or change one letter) and click <strong>Compute SHA-256 Hash</strong> again to see how the digest transforms entirely.
                </div>
            </div>
        `;
    }

    async function processSha256() {
        showAlert('sha256-error', null);
        const text = sha256TextInput.value;
        const requestId = ++currentSha256RequestId;

        try {
            sha256ResultEl.classList.remove('stale');
            sha256ResultEl.textContent = 'Computing SHA-256 hash...';
            const hash = await cryptoModule.generateSha256(text);

            if (requestId !== currentSha256RequestId) {
                return;
            }

            sha256ResultEl.textContent = hash;
            lastHashedSha256Input = text;
            updateSha256Feedback(text, hash);
        } catch (err) {
            if (requestId !== currentSha256RequestId) {
                return;
            }
            sha256ResultEl.textContent = '-';
            showAlert('sha256-error', err.message || 'Failed to compute SHA-256 hash.');
        }
    }

    btnSha256Hash?.addEventListener('click', processSha256);

    btnSha256Copy?.addEventListener('click', () => {
        showAlert('sha256-error', null);
        if (sha256ResultEl.classList.contains('stale')) {
            showAlert('sha256-error', 'Cannot copy: the input has changed. Please compute the updated hash first.');
            return;
        }
        const textToCopy = sha256ResultEl.textContent.trim();
        if (!textToCopy || textToCopy === '-' || textToCopy.startsWith('Computing') || textToCopy.startsWith('Input modified')) {
            showAlert('sha256-error', 'No valid hash to copy.');
            return;
        }
        copyToClipboard(textToCopy, btnSha256Copy);
    });

    // When the user edits input text directly, mark stale so old hash never shows as current
    sha256TextInput?.addEventListener('input', markSha256Stale);

    // Transformation: Convert current input to lowercase
    btnSha256Lowercase?.addEventListener('click', () => {
        sha256TextInput.value = sha256TextInput.value.toLowerCase();
        updateSha256CharCount();
        processSha256();
    });

    // Transformation: Capitalize first letter of current input (preserve remaining text)
    btnSha256Capitalize?.addEventListener('click', () => {
        const val = sha256TextInput.value;
        if (val.length > 0) {
            sha256TextInput.value = val.charAt(0).toUpperCase() + val.slice(1);
        }
        updateSha256CharCount();
        processSha256();
    });

    // Fixed test case presets (Empty String, Standard Pangram)
    document.querySelectorAll('[data-sha256-sample]').forEach(btn => {
        btn.addEventListener('click', () => {
            sha256TextInput.value = btn.getAttribute('data-sha256-sample');
            updateSha256CharCount();
            processSha256();
        });
    });

    // -------------------------------------------------------------------------
    // 3. Avalanche Effect Controls & Dynamic Feedback
    // -------------------------------------------------------------------------
    const avalancheInput1 = document.getElementById('avalanche-input-1');
    const avalancheInput2 = document.getElementById('avalanche-input-2');
    const avalancheHash1Stream = document.getElementById('avalanche-hash-1-stream');
    const avalancheHash2Stream = document.getElementById('avalanche-hash-2-stream');
    const statBitsDiffEl = document.getElementById('stat-bits-diff');
    const statBitPercentEl = document.getElementById('stat-bit-percent');
    const statHexDiffEl = document.getElementById('stat-hex-diff');
    const statHexPercentEl = document.getElementById('stat-hex-percent');
    const avalancheGaugeFill = document.getElementById('avalanche-gauge-fill');
    const btnAvalancheCompare = document.getElementById('btn-avalanche-compare');

    function updateAvalancheFeedback(text1, text2, hash1, hash2, diff) {
        const feedbackEl = document.getElementById('avalanche-feedback-body');
        if (!feedbackEl) return;

        if (text1 === text2) {
            feedbackEl.innerHTML = `
                <p>
                    <strong>Identical Inputs Detected:</strong> Both Message A and Message B contain the exact same string. Exactly <strong>0 / 256 bits (0%)</strong> and <strong>0 / 64 hex characters</strong> differ.
                </p>
                <p>
                    This verifies the fundamental <strong>determinism</strong> of cryptographic hash functions: identical inputs always produce the identical output digest.
                </p>
                <div class="wrap-notice">
                    <span>&bull;</span>
                    <div>
                        <strong>Try This:</strong> Alter just a single character in Message B (such as changing <code>"${escapeHtml(text1)}"</code> to <code>"${escapeHtml(text1)}!"</code>) to observe the avalanche effect in action.
                    </div>
                </div>
            `;
            return;
        }

        const bitPercent = diff.bitChangePercent.toFixed(1);
        const hexPercent = diff.hexCharChangePercent.toFixed(1);

        feedbackEl.innerHTML = `
            <p>
                <strong>Dynamic Diffusion Result:</strong> Altering the input caused <strong>${diff.differingBits} out of 256 bits (${bitPercent}%)</strong> and <strong>${diff.differingHexChars} out of 64 hexadecimal characters (${hexPercent}%)</strong> to flip in the output digest.
            </p>
            <p>
                <strong>Statistical Expectation (~50%):</strong> In a secure cryptographic hash function, each of the 256 output bits has an independent 50% probability of changing when the input is modified (resembling 256 fair coin tosses). A result near 45%–55% (here: <strong>${bitPercent}%</strong>) demonstrates optimal cryptographic diffusion. The ~50% target is a <em>statistical average expectation</em> across all possible inputs, not an exact requirement that every single pair will hit precisely 128 bits.
            </p>
            <div class="wrap-notice" style="border-color: rgba(99, 102, 241, 0.25); background: rgba(99, 102, 241, 0.08);">
                <span>&bull;</span>
                <div>
                    <strong style="color: var(--accent-indigo);">Why Hex Changes (${hexPercent}%) Exceed Bit Changes (${bitPercent}%):</strong>
                    Each hexadecimal character represents a 4-bit nibble (e.g. <code>0</code> = <code>0000</code>, <code>f</code> = <code>1111</code>). A hexadecimal character stays identical ONLY if all 4 of its bits remain unchanged: \\((0.5)^4 = 0.0625\\) (6.25%). Therefore, the theoretical expected rate of changed hexadecimal characters is <strong>100% - 6.25% = 93.75%</strong> (approximately 60 out of 64 characters on average). This is why hexadecimal character divergence (~90%–97%) is naturally much higher than the underlying 50% bit flip rate.
                </div>
            </div>
        `;
    }

    async function processAvalanche() {
        showAlert('avalanche-error', null);

        const text1 = avalancheInput1.value;
        const text2 = avalancheInput2.value;

        try {
            // Generate SHA-256 digests using core module
            const [hash1, hash2] = await Promise.all([
                cryptoModule.generateSha256(text1),
                cryptoModule.generateSha256(text2)
            ]);

            // Calculate metrics using calculateAvalancheDiff from crypto.js
            const diff = cryptoModule.calculateAvalancheDiff(hash1, hash2);

            // Render character comparison stream with visual highlighting
            let streamA = '';
            let streamB = '';

            for (let i = 0; i < 64; i++) {
                const charA = hash1[i];
                const charB = hash2[i];

                if (charA === charB) {
                    streamA += `<span class="char-match">${charA}</span>`;
                    streamB += `<span class="char-match">${charB}</span>`;
                } else {
                    streamA += `<span class="char-match">${charA}</span>`;
                    streamB += `<span class="char-diff" title="Position ${i + 1}: changed from '${charA}' to '${charB}'">${charB}</span>`;
                }
            }

            avalancheHash1Stream.innerHTML = streamA;
            avalancheHash2Stream.innerHTML = streamB;

            // Update stats cards
            statBitsDiffEl.textContent = `${diff.differingBits} / ${diff.totalBits}`;
            statBitPercentEl.textContent = `${diff.bitChangePercent.toFixed(1)}%`;
            statHexDiffEl.textContent = `${diff.differingHexChars} / 64`;
            statHexPercentEl.textContent = `${diff.hexCharChangePercent.toFixed(1)}% characters altered`;

            // Update visual progress gauge (clamped to 100%)
            const width = Math.min(Math.max(diff.bitChangePercent, 0), 100);
            avalancheGaugeFill.style.width = `${width}%`;

            // Update dynamic educational feedback
            updateAvalancheFeedback(text1, text2, hash1, hash2, diff);
        } catch (err) {
            showAlert('avalanche-error', err.message || 'Failed to analyze avalanche effect.');
        }
    }

    btnAvalancheCompare?.addEventListener('click', processAvalanche);

    // Avalanche Scenario Presets
    document.querySelectorAll('[data-avalanche-pair]').forEach(btn => {
        btn.addEventListener('click', () => {
            const pair = btn.getAttribute('data-avalanche-pair').split('|');
            if (pair.length === 2) {
                avalancheInput1.value = pair[0];
                avalancheInput2.value = pair[1];
                processAvalanche();
            }
        });
    });

    // -------------------------------------------------------------------------
    // 4. Module 4: Cryptography Knowledge Quiz (15 Questions)
    // Tiers: Beginner (5), Intermediate (5), Challenge (5)
    // -------------------------------------------------------------------------
    const LOCAL_CRYPTO_QUIZ_QUESTIONS = [
        // =====================================================================
        // Beginner Tier (Questions 1 - 5): Direct Lab Observations & Basics
        // =====================================================================
        {
            id: 'crypto-q1',
            level: 'Beginner',
            question: "In the SHA-256 Hashing lab, what do you observe about the output digest length whether you enter a short word like 'cyberlab' or a long paragraph?",
            options: [
                'Longer sentences produce much longer hash outputs',
                'The output is always strictly fixed at 64 hexadecimal characters (256 bits)',
                'The output length is completely random and changes every time',
                'Empty inputs produce an empty hash with 0 characters'
            ],
            correctIndex: 1,
            whyCorrect: 'SHA-256 is designed to always compress any message—whether empty, 1 word, or thousands of words—into an exact fixed size of 256 bits, represented as 64 hexadecimal characters.',
            whyIncorrect: [
                'Incorrect: Hash functions do not grow with input length; they always output a fixed 256-bit size.',
                'Correct answer selected!',
                'Incorrect: Cryptographic hash outputs have a strictly predictable fixed length of 64 hex characters.',
                'Incorrect: Even an empty string input produces a full 64-character hash digest in SHA-256.'
            ]
        },
        {
            id: 'crypto-q2',
            level: 'Beginner',
            question: "In the Caesar Cipher lab, when you encrypt 'Attack at dawn! 0500' with shift 3, what happens to the spaces, the exclamation point (!), and the numbers '0500'?",
            options: [
                'They are shifted forward by 3 numbers like the letters',
                'They are stripped out and deleted from the scrambled message',
                'They remain completely unchanged and stay in their exact positions',
                'They are turned into question marks'
            ],
            correctIndex: 2,
            whyCorrect: 'The standard Caesar cipher algorithm only substitutes English letters (A–Z and a–z). Numbers, spaces, and punctuation marks are preserved exactly as typed.',
            whyIncorrect: [
                'Incorrect: The Caesar cipher only shifts letters of the English alphabet; digits and symbols are not shifted.',
                'Incorrect: Punctuation and spaces are not removed; they are preserved in their original order.',
                'Correct answer selected!',
                'Incorrect: Symbols and digits are never replaced with question marks in this cipher.'
            ]
        },
        {
            id: 'crypto-q3',
            level: 'Beginner',
            question: "In the Caesar Cipher lab, when you encrypt the letter 'Z' with a shift of +3, why does it become 'C'?",
            options: [
                "Because after 'Z', the alphabet wraps around back to 'A', then 'B', then 'C'",
                'Because the cipher replaces end letters with random vowels',
                'Because capital letters shift backward instead of forward',
                'Because of a character calculation error'
            ],
            correctIndex: 0,
            whyCorrect: "The alphabet has 26 letters. When moving forward past 'Z' (position 25), the cipher cycles back to the start: 'Z' + 1 = 'A', 'Z' + 2 = 'B', and 'Z' + 3 = 'C' (modular arithmetic).",
            whyIncorrect: [
                'Correct answer selected!',
                'Incorrect: The cipher uses deterministic mathematical wrapping, not random vowel substitution.',
                'Incorrect: Capital letters shift forward just like lowercase letters.',
                'Incorrect: Wrapping around from Z to A is an intentional core feature of Caesar substitution.'
            ]
        },
        {
            id: 'crypto-q4',
            level: 'Beginner',
            question: "In the SHA-256 lab, what happens if you hash 'cyberlab' and then change only the first letter to capital 'Cyberlab'?",
            options: [
                'Only the first character of the hash changes; the rest stays identical',
                'The entire 64-character hash changes completely into a totally different digest',
                'The hash turns into uppercase letters but the characters stay the same',
                'The hash stays exactly identical because the letters are the same'
            ],
            correctIndex: 1,
            whyCorrect: 'Cryptographic hash functions are strictly case-sensitive. Changing even a single letter from lowercase to uppercase alters the underlying bytes, causing the entire 64-character digest to change.',
            whyIncorrect: [
                'Incorrect: In hashing, a small change does not produce a small output change; the whole digest is scrambled.',
                'Correct answer selected!',
                'Incorrect: The digest characters themselves change completely, not just their casing.',
                'Incorrect: Lowercase and uppercase letters have different binary byte values, so the hashes are completely different.'
            ]
        },
        {
            id: 'crypto-q5',
            level: 'Beginner',
            question: 'In the Cryptography Lab, can you get your original message back from a Caesar cipher, and can you do the same with a SHA-256 hash?',
            options: [
                'Neither can ever be reversed',
                'Both can be easily reversed with a single click',
                'You can decrypt the Caesar cipher by shifting backward, but you cannot decrypt or reverse a SHA-256 hash',
                'Only SHA-256 can be reversed, because it is a modern algorithm'
            ],
            correctIndex: 2,
            whyCorrect: 'Encryption (Caesar cipher) is two-way: knowing the shift key allows you to decrypt the text by shifting backward. Hashing (SHA-256) is a one-way mathematical function designed to be irreversible.',
            whyIncorrect: [
                'Incorrect: The Caesar cipher is easily reversible by subtracting the shift key.',
                'Incorrect: A SHA-256 hash cannot be decrypted or reversed to recover the original message.',
                'Correct answer selected!',
                'Incorrect: SHA-256 is fundamentally a one-way hash, meaning it cannot be decrypted.'
            ]
        },

        // =====================================================================
        // Intermediate Tier (Questions 6 - 10): Cipher & Hashing Mechanics
        // =====================================================================
        {
            id: 'crypto-q6',
            level: 'Intermediate',
            question: 'In the Caesar cipher, what happens if you enter a shift key larger than 26, such as 29?',
            options: [
                'The cipher crashes because the alphabet only has 26 letters',
                'It completes 1 full circle around the alphabet and performs an effective shift of +3 (29 mod 26 = 3)',
                'It shifts letters into ASCII symbols like brackets and numbers',
                'It doubles the speed of encryption'
            ],
            correctIndex: 1,
            whyCorrect: 'Because the English alphabet has 26 letters, shifting by 29 completes one full 26-letter loop and leaves a remainder of 3. In modular arithmetic, 29 mod 26 = 3, so shift 29 is identical to shift 3.',
            whyIncorrect: [
                'Incorrect: The algorithm normalizes large shift keys using modulo arithmetic (shift % 26), avoiding crashes.',
                'Correct answer selected!',
                'Incorrect: Shift keys are constrained to the 26 alphabetic characters and do not bleed into non-alphabet symbols.',
                'Incorrect: Shift magnitude does not affect execution speed.'
            ]
        },
        {
            id: 'crypto-q7',
            level: 'Intermediate',
            question: 'In the Caesar cipher, how does entering a negative shift key like -1 work?',
            options: [
                "It shifts letters backward along the alphabet, making 'A' become 'Z' (equivalent to a forward shift of +25)",
                'Negative numbers are rejected as invalid mathematical operations',
                'It inverts the capitalization of every letter',
                'It reverses the word order of the sentence'
            ],
            correctIndex: 0,
            whyCorrect: "A negative shift moves backward. Shifting 'A' backward by 1 position wraps to 'Z'. In modular arithmetic on a 26-letter ring, -1 mod 26 is mathematically equivalent to +25.",
            whyIncorrect: [
                'Correct answer selected!',
                'Incorrect: Negative shift keys are completely valid in modular arithmetic and supported by the lab.',
                'Incorrect: Negative shifts do not alter letter capitalization.',
                'Incorrect: The Caesar cipher shifts individual characters; it never reorders words in a sentence.'
            ]
        },
        {
            id: 'crypto-q8',
            level: 'Intermediate',
            question: "Why is ROT13 (Caesar cipher with shift key 13) called 'its own inverse' (reciprocal)?",
            options: [
                'Because it encrypts consonants and leaves vowels unchanged',
                'Because 13 is half of 26, so applying ROT13 twice returns you back to the original text (13 + 13 = 26 = 0)',
                'Because it is mathematically impossible to break',
                'Because it was invented by thirteen Roman emperors'
            ],
            correctIndex: 1,
            whyCorrect: 'The English alphabet has 26 letters. Shifting by 13 twice yields a total shift of 26. Since 26 mod 26 = 0, applying ROT13 to ciphertext automatically decrypts it back to plaintext.',
            whyIncorrect: [
                'Incorrect: ROT13 shifts all letters equally across the alphabet.',
                'Correct answer selected!',
                'Incorrect: ROT13 provides zero real security and is easily readable by anyone.',
                'Incorrect: The name ROT13 stands for "Rotate by 13 places", referring to its shift value.'
            ]
        },
        {
            id: 'crypto-q9',
            level: 'Intermediate',
            question: "What does it mean when we say a cryptographic hash function like SHA-256 is 'deterministic'?",
            options: [
                'The hash digest changes randomly every time you compute it',
                'The exact same input text will always produce the exact same 64-character hash digest every single time',
                'The algorithm can determine your original password from the digest',
                'The hash expires after a determined period of time'
            ],
            correctIndex: 1,
            whyCorrect: 'Determinism means consistency: whenever you provide the exact same input bytes, SHA-256 will execute the exact same mathematical steps and output the exact same digest every time.',
            whyIncorrect: [
                'Incorrect: If hash outputs changed randomly for the same input, integrity verification would be impossible.',
                'Correct answer selected!',
                'Incorrect: Deterministic does not mean reversible; hashes cannot reveal the original input.',
                'Incorrect: Cryptographic hashes are mathematical outputs and never expire.'
            ]
        },
        {
            id: 'crypto-q10',
            level: 'Intermediate',
            question: "What does the 'Avalanche Effect' demonstrate in the Cryptography Lab?",
            options: [
                'That computation time grows exponentially as the file size grows',
                'That changing just 1 character in the input causes approximately 50% of the output bits to flip unpredictably',
                'That hash collisions accumulate until the database overflows',
                'That encrypted data gets compressed by 50%'
            ],
            correctIndex: 1,
            whyCorrect: 'The avalanche effect demonstrates cryptographic diffusion: flipping even a single bit in the input causes about half of all output bits to flip randomly, completely obscuring input patterns.',
            whyIncorrect: [
                'Incorrect: The avalanche effect refers to output bit divergence, not execution speed.',
                'Correct answer selected!',
                'Incorrect: Avalanche effect is an essential security property, not a collision defect.',
                'Incorrect: Hashes output a fixed 256 bits regardless of input, and do not perform file compression.'
            ]
        },

        // =====================================================================
        // Challenge Tier (Questions 11 - 15): Deep Cryptographic Principles
        // =====================================================================
        {
            id: 'crypto-q11',
            level: 'Challenge',
            question: 'In cryptographic diffusion, why is approximately 50% bit flip the optimal target in the avalanche effect, rather than 100%?',
            options: [
                'Because exactly half of all ASCII characters are vowels',
                'Because ~50% represents ideal pseudorandom diffusion where each bit behaves like an independent fair coin toss (flipping 100% would be a predictable inversion)',
                'Because 128 of the 256 bits are reserved for parity checksums',
                'Because any score above 50% indicates an algorithm degradation'
            ],
            correctIndex: 1,
            whyCorrect: "Claude Shannon's principle of diffusion requires that every output bit have an independent 50% chance of flipping (like tossing 256 fair coins). If 100% of bits flipped, the output would be completely predictable (a simple bitwise NOT inversion).",
            whyIncorrect: [
                'Incorrect: Bit divergence has nothing to do with vowel counts.',
                'Correct answer selected!',
                'Incorrect: SHA-256 does not reserve bits for parity checksums; all 256 bits are part of the digest.',
                'Incorrect: Statistical fluctuation around 50% is natural and does not indicate algorithm degradation.'
            ]
        },
        {
            id: 'crypto-q12',
            level: 'Challenge',
            question: 'When an avalanche test shows ~50% bit divergence, what is the mathematically expected percentage of changed hexadecimal characters, and why?',
            options: [
                'Exactly 50%, because hex characters directly mirror the bit flip rate',
                'Approximately 93.75% (~60 of 64 characters), because each hex character represents 4 bits and only stays identical if all 4 bits do not flip (0.5⁴ = 6.25%)',
                '100% always, because any bit flip forces all characters to change',
                '75%, because hexadecimal numbers are base 16'
            ],
            correctIndex: 1,
            whyCorrect: 'Each hexadecimal character represents a 4-bit nibble. A hex character remains unchanged ONLY if all 4 bits remain unchanged: (0.5)⁴ = 0.0625 (6.25%). Therefore, the theoretical expected rate of changed hex characters is 100% - 6.25% = 93.75% (~60 out of 64 characters on average).',
            whyIncorrect: [
                'Incorrect: Hex characters represent 4 bits each, so their divergence rate is much higher than 50%.',
                'Correct answer selected!',
                'Incorrect: Pure randomness allows roughly 1 in 16 nibbles (6.25%) to remain identical by chance.',
                'Incorrect: 75% does not account for the joint probability across all 4 bits in a nibble.'
            ]
        },
        {
            id: 'crypto-q13',
            level: 'Challenge',
            question: "Why does the property of 'pre-image resistance' make SHA-256 secure for storing passwords in a database?",
            options: [
                'Because it compresses passwords so they take up less disk space',
                'Because given only the stored hash digest h, it is computationally infeasible for an attacker to calculate the original password m such that H(m) = h',
                "Because it encrypts the password using the user's secret PIN",
                'Because it prevents users from choosing short passwords'
            ],
            correctIndex: 1,
            whyCorrect: 'Pre-image resistance (the one-way property) guarantees that even if an attacker steals the database containing password hash digests, they cannot mathematically reverse or solve the function to recover the original plaintext passwords.',
            whyIncorrect: [
                'Incorrect: Hashes are used for security and integrity, not storage compression.',
                'Correct answer selected!',
                'Incorrect: Hashing does not use keys or PINs; it is an unkeyed one-way function.',
                'Incorrect: Hash functions do not enforce password complexity policies.'
            ]
        },
        {
            id: 'crypto-q14',
            level: 'Challenge',
            question: 'Mathematically, why does a Caesar shift key of -5 produce the exact same ciphertext as a forward shift key of +21?',
            options: [
                'Because 21 is a prime number in cryptography',
                'Because in modular arithmetic with a 26-letter alphabet, ((-5 mod 26) + 26) mod 26 = 21, landing on the identical letter',
                'Because the browser ignores the minus sign during execution',
                'Because Caesar ciphers reverse character codes for negative numbers'
            ],
            correctIndex: 1,
            whyCorrect: 'The Caesar cipher operates on a circular ring of 26 letters. Stepping backward 5 positions lands on the exact same letter as stepping forward 21 positions (26 - 5 = 21). Modulo 26 arithmetic treats -5 and +21 as congruent.',
            whyIncorrect: [
                'Incorrect: The primality of 21 is irrelevant; the equivalence arises from the alphabet size 26.',
                'Correct answer selected!',
                'Incorrect: The minus sign is not ignored; it is correctly processed as a negative number in modulo 26.',
                'Incorrect: Character codes are shifted, not reversed.'
            ]
        },
        {
            id: 'crypto-q15',
            level: 'Challenge',
            question: 'How does the Bitwise XOR operator (^) in calculateAvalancheDiff isolate differing bits between two hexadecimal characters?',
            options: [
                'By subtracting the ASCII numbers of the characters',
                'By outputting a 1 only when corresponding bits differ (0 ^ 1 = 1, 1 ^ 0 = 1), isolating differences across the 4-bit nibbles',
                'By checking if both characters are vowels or consonants',
                'By reversing the order of the bits in memory'
            ],
            correctIndex: 1,
            whyCorrect: 'The Bitwise XOR (Exclusive OR) operation outputs 1 if and only if the two input bits differ (0 ^ 1 = 1 and 1 ^ 0 = 1). Comparing nibbles with XOR allows the function to count the exact number of set bits (differing bits) across all 256 bits.',
            whyIncorrect: [
                'Incorrect: ASCII subtraction does not measure individual bit-level differences.',
                'Correct answer selected!',
                'Incorrect: XOR operates strictly on binary bits, not linguistic vowel/consonant properties.',
                'Incorrect: XOR does not reverse bit ordering in memory.'
            ]
        }
    ];

    // Quiz state variables
    let activeQuestions = LOCAL_CRYPTO_QUIZ_QUESTIONS;
    let currentQuizIndex = 0;
    const userAnswers = {}; // Mapping: questionId -> selectedOptionIndex

    const quizProgressText = document.getElementById('quiz-progress-text');
    const quizLevelIndicator = document.getElementById('quiz-level-indicator');
    const quizDifficultyTag = document.getElementById('quiz-difficulty-tag');
    const quizProgressFill = document.getElementById('quiz-progress-fill');
    const quizQuestionText = document.getElementById('quiz-question-text');
    const quizOptionsContainer = document.getElementById('quiz-options-container');
    const quizQuestionCard = document.getElementById('quiz-question-container');
    const quizNavRow = document.getElementById('quiz-nav-row');
    const btnQuizPrev = document.getElementById('btn-quiz-prev');
    const btnQuizNext = document.getElementById('btn-quiz-next');
    const quizResultsContainer = document.getElementById('quiz-results-container');
    const quizScoreBadge = document.getElementById('quiz-score-badge');
    const quizResultsHeading = document.getElementById('quiz-results-heading');
    const quizResultsSubtext = document.getElementById('quiz-results-subtext');
    const quizReviewList = document.getElementById('quiz-review-list');
    const btnQuizRestart = document.getElementById('btn-quiz-restart');

    // Attempt to load questions from backend GET /api/quizzes/cryptography with fallback
    async function initQuizQuestions() {
        try {
            const response = await fetch('/api/quizzes/cryptography');
            if (response.ok) {
                const data = await response.json();
                if (data && Array.isArray(data.questions) && data.questions.length > 0) {
                    activeQuestions = data.questions.map((bq, idx) => {
                        const localQ = LOCAL_CRYPTO_QUIZ_QUESTIONS[idx] || {};
                        return {
                            id: bq.id || localQ.id || `crypto-q${idx + 1}`,
                            level: localQ.level || 'Intermediate',
                            question: bq.question || localQ.question,
                            options: bq.options || localQ.options,
                            correctIndex: localQ.correctIndex !== undefined ? localQ.correctIndex : 0,
                            whyCorrect: localQ.whyCorrect || 'Correct answer verified by cryptography principles.',
                            whyIncorrect: localQ.whyIncorrect || []
                        };
                    });
                }
            }
        } catch {
            // Backend offline: use LOCAL_CRYPTO_QUIZ_QUESTIONS smoothly
            activeQuestions = LOCAL_CRYPTO_QUIZ_QUESTIONS;
        }

        renderCurrentQuestion();
    }

    function renderCurrentQuestion() {
        if (!activeQuestions || activeQuestions.length === 0) return;

        const total = activeQuestions.length;
        const q = activeQuestions[currentQuizIndex];

        // Update progress indicators
        if (quizProgressText) {
            quizProgressText.textContent = `Question ${currentQuizIndex + 1} of ${total}`;
        }
        if (quizLevelIndicator) {
            quizLevelIndicator.textContent = `Tier: ${q.level}`;
        }
        if (quizDifficultyTag) {
            quizDifficultyTag.textContent = q.level;
            quizDifficultyTag.className = 'card-tag ' + (
                q.level === 'Beginner' ? 'tag-blue' :
                q.level === 'Intermediate' ? 'tag-emerald' : 'tag-amber'
            );
        }
        if (quizProgressFill) {
            const percent = ((currentQuizIndex + 1) / total) * 100;
            quizProgressFill.style.width = `${percent}%`;
        }

        // Render question text with optional Challenge encouragement banner
        if (quizQuestionText) {
            if (q.level === 'Challenge') {
                quizQuestionText.innerHTML = `
                    <div class="challenge-banner">
                        <span>🧠</span>
                        <div><strong>Challenge Tier:</strong> This question explores advanced cryptographic theory. Take your time!</div>
                    </div>
                    <div>${escapeHtml(q.question)}</div>
                `;
            } else {
                quizQuestionText.textContent = q.question;
            }
        }

        // Render options (A, B, C, D)
        if (quizOptionsContainer) {
            quizOptionsContainer.innerHTML = '';
            const optionLabels = ['A', 'B', 'C', 'D'];

            q.options.forEach((optText, optIdx) => {
                const isSelected = userAnswers[q.id] === optIdx;

                const card = document.createElement('div');
                card.className = `option-card ${isSelected ? 'selected' : ''}`;
                card.setAttribute('role', 'radio');
                card.setAttribute('aria-checked', isSelected ? 'true' : 'false');
                card.innerHTML = `
                    <div class="option-indicator">${optionLabels[optIdx]}</div>
                    <div class="option-text">${escapeHtml(optText)}</div>
                `;

                card.addEventListener('click', () => {
                    userAnswers[q.id] = optIdx;
                    // Update visual selection
                    document.querySelectorAll('.option-card').forEach(c => c.classList.remove('selected'));
                    card.classList.add('selected');
                });

                quizOptionsContainer.appendChild(card);
            });
        }

        // Update navigation buttons
        if (btnQuizPrev) {
            btnQuizPrev.disabled = currentQuizIndex === 0;
        }
        if (btnQuizNext) {
            if (currentQuizIndex === total - 1) {
                btnQuizNext.innerHTML = '<span>Submit Quiz &check;</span>';
                btnQuizNext.className = 'btn btn-primary';
            } else {
                btnQuizNext.innerHTML = '<span>Next &rarr;</span>';
                btnQuizNext.className = 'btn btn-primary';
            }
        }
    }

    async function submitQuiz() {
        const total = activeQuestions.length;
        let score = 0;

        // Evaluate score locally
        activeQuestions.forEach(q => {
            if (userAnswers[q.id] === q.correctIndex) {
                score++;
            }
        });

        const percentage = Math.round((score / total) * 100);

        // Attempt backend submission to POST /api/quizzes/cryptography/attempts
        try {
            const submissionPayload = {
                answers: activeQuestions.map(q => ({
                    questionId: q.id,
                    selectedIndex: userAnswers[q.id] !== undefined ? userAnswers[q.id] : -1
                }))
            };

            await fetch('/api/quizzes/cryptography/attempts', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(submissionPayload)
            });

            // Mark module complete on backend if passing score achieved
            if (score >= 10) {
                await fetch('/api/progress/cryptography/complete', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' }
                });
            }
        } catch {
            // Backend offline: continue with smooth client-side results
        }

        // Hide question card and navigation row; display results container
        if (quizQuestionCard) quizQuestionCard.style.display = 'none';
        if (quizNavRow) quizNavRow.style.display = 'none';
        if (quizResultsContainer) quizResultsContainer.style.display = 'block';

        // Update score badge and summary text
        if (quizScoreBadge) {
            quizScoreBadge.textContent = `${score} / ${total} (${percentage}%)`;
            quizScoreBadge.style.color = percentage >= 70 ? 'var(--accent-emerald)' : 'var(--accent-amber)';
        }
        if (quizResultsHeading) {
            quizResultsHeading.textContent = percentage >= 70
                ? 'Excellent Mastery!'
                : 'Quiz Completed — Review Key Concepts';
        }
        if (quizResultsSubtext) {
            quizResultsSubtext.textContent = percentage >= 70
                ? 'You have demonstrated a comprehensive understanding of classical substitution, one-way hashing, and cryptographic diffusion.'
                : 'Review the detailed question explanations below to strengthen your understanding of cryptography fundamentals.';
        }

        // Render comprehensive question-by-question review list with actionable feedback
        if (quizReviewList) {
            quizReviewList.innerHTML = '';

            activeQuestions.forEach((q, idx) => {
                const userSelected = userAnswers[q.id];
                const isCorrect = userSelected === q.correctIndex;
                const optionLabels = ['A', 'B', 'C', 'D'];

                const userAnsText = userSelected !== undefined
                    ? `${optionLabels[userSelected]}: ${q.options[userSelected]}`
                    : 'No answer selected';
                const correctAnsText = `${optionLabels[q.correctIndex]}: ${q.options[q.correctIndex]}`;

                // Specific feedback for why chosen option was right or wrong
                const incorrectFeedback = (userSelected !== undefined && q.whyIncorrect && q.whyIncorrect[userSelected])
                    ? q.whyIncorrect[userSelected]
                    : 'No option was selected for this question.';

                const item = document.createElement('div');
                item.className = `review-item ${isCorrect ? 'correct' : 'incorrect'}`;
                item.innerHTML = `
                    <div class="review-item-header">
                        <span class="review-q-title">Q${idx + 1} (${q.level}): ${escapeHtml(q.question)}</span>
                        <span class="review-badge ${isCorrect ? 'badge-correct' : 'badge-incorrect'}">
                            ${isCorrect ? 'Correct &check;' : 'Incorrect &cross;'}
                        </span>
                    </div>
                    <div class="review-answers">
                        <div class="review-ans-row">
                            <strong>Your Answer:</strong> <span style="color: ${isCorrect ? 'var(--accent-emerald)' : 'var(--accent-rose)'};">${escapeHtml(userAnsText)}</span>
                        </div>
                        ${!isCorrect ? `
                        <div class="review-ans-row">
                            <strong>Correct Answer:</strong> <span style="color: var(--accent-emerald);">${escapeHtml(correctAnsText)}</span>
                        </div>` : ''}
                    </div>
                    <div class="review-feedback-box">
                        ${!isCorrect ? `
                        <div class="feedback-row incorrect-reason">
                            <strong>Why your choice was incorrect:</strong> ${escapeHtml(incorrectFeedback)}
                        </div>` : ''}
                        <div class="feedback-row correct-reason">
                            <strong>Why the correct answer is right:</strong> ${escapeHtml(q.whyCorrect)}
                        </div>
                    </div>
                `;

                quizReviewList.appendChild(item);
            });
        }
    }

    // Previous button event
    btnQuizPrev?.addEventListener('click', () => {
        if (currentQuizIndex > 0) {
            currentQuizIndex--;
            renderCurrentQuestion();
        }
    });

    // Next / Submit button event
    btnQuizNext?.addEventListener('click', () => {
        if (currentQuizIndex < activeQuestions.length - 1) {
            currentQuizIndex++;
            renderCurrentQuestion();
        } else {
            submitQuiz();
        }
    });

    // Restart Quiz event
    btnQuizRestart?.addEventListener('click', () => {
        // Clear user answers and reset index
        for (const key in userAnswers) {
            delete userAnswers[key];
        }
        currentQuizIndex = 0;

        // Show question card and nav row; hide results container
        if (quizQuestionCard) quizQuestionCard.style.display = 'block';
        if (quizNavRow) quizNavRow.style.display = 'flex';
        if (quizResultsContainer) quizResultsContainer.style.display = 'none';

        renderCurrentQuestion();
    });

    // -------------------------------------------------------------------------
    // Initial Evaluation: Populate live calculations on page load
    // -------------------------------------------------------------------------
    updateCaesarCharCount();
    updateSha256CharCount();
    processCaesar(true);
    processSha256();
    processAvalanche();
    initQuizQuestions();
});
