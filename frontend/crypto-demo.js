/**
 * CYBERLAB — Cryptography Lab Controller
 * Author: Member 2 (Cryptography)
 * File: frontend/crypto-demo.js
 *
 * Drives interactive experiments for Caesar Cipher, SHA-256 Hashing,
 * and Avalanche Effect analysis inside #crypto-module-content using
 * the core algorithms exposed via window.CryptoModule (frontend/js/crypto.js).
 */

document.addEventListener('DOMContentLoaded', () => {
    const cryptoModule = window.CryptoModule;
    const cryptoRoot = document.getElementById('crypto-module-content');

    if (!cryptoModule) {
        console.error('CryptoModule is missing. Ensure frontend/js/crypto.js is loaded prior to crypto-demo.js.');
        return;
    }

    if (!cryptoRoot) {
        console.error('#crypto-module-content container not found.');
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
            const len = caesarTextInput.value.length;
            caesarCharCount.textContent = `${len} character${len === 1 ? '' : 's'}`;
        }
    }

    function updateCaesarFeedback(text, rawShift, result, isEncrypt) {
        const feedbackEl = document.getElementById('caesar-feedback-body');
        if (!feedbackEl) return;

        const parsedShift = Number(rawShift);
        const normalized = cryptoModule.normalizeShift(rawShift);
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
                        wrappedExamples.push(`'${escapeHtml(inChar)}' &rarr; '${escapeHtml(outChar)}'`);
                    }
                }
            }
        }

        const mappingHtml = mappings.length > 0
            ? `<div class="mapping-chips-container">
                 ${mappings.map(m => `<span class="map-chip">'${escapeHtml(m.from)}' &rarr; '${escapeHtml(m.to)}'</span>`).join('')}
               </div>`
            : `<p style="color: var(--crypto-text-muted); font-size: 0.85rem;">(No alphabetic letters were present in the message to shift.)</p>`;

        let wrapHtml = '';
        if (hasWrapped) {
            wrapHtml = `
                <div class="wrap-notice">
                    <span>&bull;</span>
                    <div>
                        <strong>Alphabet Boundary Wrapping Occurred:</strong>
                        Letters near the end of the alphabet advanced past 'Z' (or 'z') and cycled back to 'A' (or 'a') using modular arithmetic: <code>(P + k) mod 26</code>.
                        Examples: ${wrappedExamples.join(', ')}. Spaces, punctuation, and numbers remained untouched.
                    </div>
                </div>`;
        } else if (mappings.length > 0) {
            wrapHtml = `
                <p style="font-size: 0.85rem; color: var(--crypto-text-muted); margin-top: 6px;">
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
        if (!caesarTextInput || !caesarShiftInput || !caesarResultEl) return;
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
        if (!caesarResultEl || !caesarTextInput) return;
        const currentOutput = caesarResultEl.textContent;
        if (currentOutput && currentOutput !== 'Result will appear here...') {
            caesarTextInput.value = currentOutput;
            updateCaesarCharCount();
            showAlert('caesar-error', null);
            processCaesar(false);
        }
    });

    btnCaesarCopy?.addEventListener('click', () => {
        if (!caesarResultEl) return;
        copyToClipboard(caesarResultEl.textContent, btnCaesarCopy);
    });

    caesarTextInput?.addEventListener('input', updateCaesarCharCount);

    // Caesar Shift Presets (scoped inside #crypto-module-content)
    cryptoRoot.querySelectorAll('[data-caesar-shift]').forEach(btn => {
        btn.addEventListener('click', () => {
            if (!caesarShiftInput) return;
            const shift = btn.getAttribute('data-caesar-shift');
            caesarShiftInput.value = shift;
            processCaesar(true);
        });
    });

    // Caesar Text Presets (scoped inside #crypto-module-content)
    cryptoRoot.querySelectorAll('[data-caesar-text]').forEach(btn => {
        btn.addEventListener('click', () => {
            if (!caesarTextInput) return;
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
            return '<em style="color: var(--crypto-text-muted);">&lt;empty string&gt;</em>';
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
        if (!sha256TextInput || !sha256ResultEl) return;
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
                    <p style="color: var(--crypto-text-muted); font-style: italic;">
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
                <strong>Fixed-Length &amp; One-Way (Pre-Image Resistance):</strong> Whether your input is empty, a single word, or an entire document, SHA-256 consistently produces exactly <strong>256 bits (32 bytes = 64 hexadecimal characters)</strong>. Because cryptographic hashing is one-way (not encryption), it is mathematically infeasible to decrypt or reverse this digest to recover your original message.
            </p>
            <div class="wrap-notice notice-emerald">
                <span>&bull;</span>
                <div>
                    <strong>Interactive Learning Tip:</strong>
                    Change just a single character (e.g. modify capitalization, add a period, or change one letter) and click <strong>Compute SHA-256 Hash</strong> again to see how the digest transforms entirely.
                </div>
            </div>
        `;
    }

    async function processSha256() {
        if (!sha256TextInput || !sha256ResultEl) return;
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
        if (!sha256ResultEl) return;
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
        if (!sha256TextInput) return;
        sha256TextInput.value = sha256TextInput.value.toLowerCase();
        updateSha256CharCount();
        processSha256();
    });

    // Transformation: Capitalize first letter of current input (preserve remaining text)
    btnSha256Capitalize?.addEventListener('click', () => {
        if (!sha256TextInput) return;
        const val = sha256TextInput.value;
        if (val.length > 0) {
            sha256TextInput.value = val.charAt(0).toUpperCase() + val.slice(1);
        }
        updateSha256CharCount();
        processSha256();
    });

    // Fixed test case presets (Empty String, Standard Pangram)
    cryptoRoot.querySelectorAll('[data-sha256-sample]').forEach(btn => {
        btn.addEventListener('click', () => {
            if (!sha256TextInput) return;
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

    let currentAvalancheRequestId = 0;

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
                <strong>Statistical Expectation (~50%):</strong> In a secure cryptographic hash function, each of the 256 output bits has an independent 50% probability of changing when the input is modified (resembling 256 fair coin tosses). A result near 45%&ndash;55% (here: <strong>${bitPercent}%</strong>) demonstrates optimal cryptographic diffusion. The ~50% target is a <em>statistical average expectation</em> across all possible inputs, not an exact requirement that every single pair will hit precisely 128 bits.
            </p>
            <div class="wrap-notice notice-indigo">
                <span>&bull;</span>
                <div>
                    <strong>Why Hex Changes (${hexPercent}%) Exceed Bit Changes (${bitPercent}%):</strong>
                    Each hexadecimal character represents a 4-bit nibble (e.g. <code>0</code> = <code>0000</code>, <code>f</code> = <code>1111</code>). A hexadecimal character stays identical ONLY if all 4 of its bits remain unchanged: <code>(0.5)<sup>4</sup> = 0.0625</code> (6.25%). Therefore, the theoretical expected rate of changed hexadecimal characters is <strong>100% - 6.25% = 93.75%</strong> (approximately 60 out of 64 characters on average). This is why hexadecimal character divergence (~90%&ndash;97%) is naturally much higher than the underlying 50% bit flip rate.
                </div>
            </div>
        `;
    }

    async function processAvalanche() {
        if (!avalancheInput1 || !avalancheInput2 || !avalancheHash1Stream || !avalancheHash2Stream) return;
        showAlert('avalanche-error', null);

        const text1 = avalancheInput1.value;
        const text2 = avalancheInput2.value;
        const requestId = ++currentAvalancheRequestId;

        try {
            // Generate SHA-256 digests using core module
            const [hash1, hash2] = await Promise.all([
                cryptoModule.generateSha256(text1),
                cryptoModule.generateSha256(text2)
            ]);

            if (requestId !== currentAvalancheRequestId) {
                return;
            }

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
            if (requestId !== currentAvalancheRequestId) {
                return;
            }
            showAlert('avalanche-error', err.message || 'Failed to analyze avalanche effect.');
        }
    }

    btnAvalancheCompare?.addEventListener('click', processAvalanche);

    // Avalanche Scenario Presets (scoped inside #crypto-module-content)
    cryptoRoot.querySelectorAll('[data-avalanche-pair]').forEach(btn => {
        btn.addEventListener('click', () => {
            if (!avalancheInput1 || !avalancheInput2) return;
            const pair = btn.getAttribute('data-avalanche-pair').split('|');
            if (pair.length === 2) {
                avalancheInput1.value = pair[0];
                avalancheInput2.value = pair[1];
                processAvalanche();
            }
        });
    });

    // -------------------------------------------------------------------------
    // Initial Evaluation: Populate live calculations on page load
    // -------------------------------------------------------------------------
    updateCaesarCharCount();
    updateSha256CharCount();
    processCaesar(true);
    processSha256();
    processAvalanche();
});
