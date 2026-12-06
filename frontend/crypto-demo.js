/**
 * CYBERLAB — Cryptography Lab Controller
 * Author: Member 1 (Cryptography)
 * File: frontend/crypto-demo.js
 *
 * Drives interactive experiments for Caesar Cipher, Caesar Brute-Force,
 * SHA-256 Hashing, Hash Integrity Checker, and Avalanche Effect analysis
 * inside #crypto-module-content using window.CryptoModule (frontend/js/crypto.js).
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
    // Utilities: Escape HTML, Alerts, Web Crypto Availability, Presets, Clipboard
    // -------------------------------------------------------------------------
    const copyResetTimers = new WeakMap();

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

    function isWebCryptoAvailable() {
        if (typeof cryptoModule.isWebCryptoAvailable === 'function') {
            return cryptoModule.isWebCryptoAvailable();
        }
        return Boolean(
            typeof window !== 'undefined' &&
            window.crypto &&
            window.crypto.subtle &&
            typeof window.crypto.subtle.digest === 'function'
        );
    }

    function renderWebCryptoUnavailableNotice(feedbackEl, featureName) {
        if (!feedbackEl) return;
        feedbackEl.innerHTML = `
            <div class="wrap-notice">
                <span>&bull;</span>
                <div>
                    <strong>Web Crypto API Unavailable (${escapeHtml(featureName)}):</strong>
                    Browser cryptographic hashing (<code>crypto.subtle.digest</code>) requires a
                    <strong>Secure Context</strong> such as <code>https://</code> or <code>http://localhost</code>
                    (<code>127.0.0.1</code>). When opened from a plain <code>http://</code> LAN address or
                    <code>file://</code> URL, browsers block <code>crypto.subtle</code>.
                </div>
            </div>
            <p style="margin-top: 8px; font-size: 0.86rem; color: var(--crypto-text-muted);">
                <strong>What still works:</strong> Caesar Cipher encryption/decryption and the 26-shift Brute-Force
                demonstration run with pure JavaScript and remain fully functional in this environment.
            </p>
        `;
    }

    function setActivePreset(selector, activeBtn) {
        cryptoRoot.querySelectorAll(selector).forEach(btn => {
            btn.setAttribute('aria-pressed', btn === activeBtn ? 'true' : 'false');
        });
    }

    function showCopiedFeedback(buttonElement) {
        if (!buttonElement) return;
        if (!buttonElement.dataset.defaultLabel) {
            buttonElement.dataset.defaultLabel = buttonElement.textContent;
        }
        const existingTimer = copyResetTimers.get(buttonElement);
        if (existingTimer) {
            clearTimeout(existingTimer);
        }

        buttonElement.textContent = 'Copied!';
        buttonElement.classList.add('copied');

        const timerId = setTimeout(() => {
            buttonElement.textContent = buttonElement.dataset.defaultLabel || 'Copy';
            buttonElement.classList.remove('copied');
            copyResetTimers.delete(buttonElement);
        }, 1800);

        copyResetTimers.set(buttonElement, timerId);
    }

    async function copyToClipboard(text, buttonElement, errorElementId) {
        if (!text || text === '-' || text === 'Result will appear here...' || text.startsWith('Input modified')) {
            return false;
        }

        if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            try {
                await navigator.clipboard.writeText(text);
                showCopiedFeedback(buttonElement);
                return true;
            } catch {
                // Fall through to execCommand fallback
            }
        }

        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.setAttribute('readonly', '');
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);

        let fallbackOk = false;
        try {
            if (typeof textarea.select === 'function') {
                textarea.select();
            }
            fallbackOk = typeof document.execCommand === 'function' && Boolean(document.execCommand('copy'));
        } catch {
            fallbackOk = false;
        } finally {
            document.body.removeChild(textarea);
        }

        if (fallbackOk) {
            showCopiedFeedback(buttonElement);
            return true;
        }

        if (errorElementId) {
            showAlert(errorElementId, 'Unable to copy automatically. Please select and copy the text manually.');
        }
        return false;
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

    let lastCaesarInput = null;
    let lastCaesarShift = null;

    function updateCaesarCharCount() {
        if (caesarCharCount && caesarTextInput) {
            const len = caesarTextInput.value.length;
            caesarCharCount.textContent = `${len} character${len === 1 ? '' : 's'}`;
        }
    }

    function markCaesarStale(clearPresets = false) {
        updateCaesarCharCount();
        showAlert('caesar-error', null);
        if (clearPresets) {
            setActivePreset('[data-caesar-text]', null);
            setActivePreset('[data-caesar-shift]', null);
        }
        if (!caesarTextInput || !caesarShiftInput || !caesarResultEl) return;

        if (caesarTextInput.value !== lastCaesarInput || caesarShiftInput.value !== lastCaesarShift) {
            caesarResultEl.classList.add('stale');
            caesarResultEl.textContent = 'Input modified — click "Encrypt Message" or "Decrypt Message" to update';

            const feedbackEl = document.getElementById('caesar-feedback-body');
            if (feedbackEl) {
                feedbackEl.innerHTML = `
                    <p style="color: var(--crypto-text-muted); font-style: italic;">
                        The message or shift key has changed. Click <strong>Encrypt Message</strong> or
                        <strong>Decrypt Message</strong> to compute the updated cipher output and character mapping.
                    </p>
                `;
            }
        }
    }

    function updateCaesarFeedback(text, rawShift, result, isEncrypt) {
        const feedbackEl = document.getElementById('caesar-feedback-body');
        if (!feedbackEl) return;

        const parsedShift = Number(rawShift);
        const normalized = cryptoModule.normalizeShift(rawShift);
        const effectiveShift = isEncrypt ? normalized : (26 - normalized) % 26;
        const fullCycles = Math.trunc(parsedShift / 26);

        let shiftDesc = '';
        if (isEncrypt) {
            if (parsedShift === normalized) {
                shiftDesc = `Encrypted plaintext (original message) using forward shift <strong>+${parsedShift}</strong> (${parsedShift} position${parsedShift === 1 ? '' : 's'} along the English alphabet).`;
            } else if (parsedShift < 0) {
                shiftDesc = `Negative shift key <strong>${parsedShift}</strong> applied a backward shift, which is mathematically equivalent to a forward shift of <strong>+${normalized}</strong> (mod 26).`;
            } else {
                shiftDesc = `Large shift key <strong>${parsedShift}</strong> completed ${fullCycles} full cycle${fullCycles === 1 ? '' : 's'} around the alphabet and was normalized to an effective shift of <strong>+${normalized}</strong> (${parsedShift} mod 26 = ${normalized}).`;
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
            lastCaesarInput = null;
            lastCaesarShift = null;
            caesarResultEl.classList.add('stale');
            caesarResultEl.textContent = '-';
            const feedbackEl = document.getElementById('caesar-feedback-body');
            if (feedbackEl) {
                feedbackEl.innerHTML = `<p style="color: var(--crypto-text-muted); font-style: italic;">Enter a message above to see shift mechanics and character mappings.</p>`;
            }
            showAlert('caesar-error', 'Please enter a message to process.');
            return;
        }

        try {
            const result = isEncrypt
                ? cryptoModule.encryptCaesar(text, shiftVal)
                : cryptoModule.decryptCaesar(text, shiftVal);

            caesarResultEl.classList.remove('stale');
            caesarResultEl.textContent = result;
            lastCaesarInput = text;
            lastCaesarShift = shiftVal;
            updateCaesarFeedback(text, shiftVal, result, isEncrypt);
        } catch (err) {
            lastCaesarInput = null;
            lastCaesarShift = null;
            caesarResultEl.classList.add('stale');
            caesarResultEl.textContent = '-';
            const feedbackEl = document.getElementById('caesar-feedback-body');
            if (feedbackEl) {
                feedbackEl.innerHTML = `<p style="color: var(--crypto-text-muted); font-style: italic;">Enter a valid integer shift key and message to see character mappings.</p>`;
            }
            showAlert('caesar-error', err.message || 'Invalid shift value or message.');
        }
    }

    btnCaesarEncrypt?.addEventListener('click', () => processCaesar(true));
    btnCaesarDecrypt?.addEventListener('click', () => processCaesar(false));

    btnCaesarSwap?.addEventListener('click', () => {
        if (!caesarResultEl || !caesarTextInput) return;
        if (caesarResultEl.classList.contains('stale')) {
            showAlert('caesar-error', 'Cannot swap: please encrypt or decrypt the current input first.');
            return;
        }
        const currentOutput = caesarResultEl.textContent;
        if (currentOutput && currentOutput !== '-' && currentOutput !== 'Result will appear here...') {
            caesarTextInput.value = currentOutput;
            updateCaesarCharCount();
            setActivePreset('[data-caesar-text]', null);
            showAlert('caesar-error', null);
            processCaesar(false);
        }
    });

    btnCaesarCopy?.addEventListener('click', () => {
        if (!caesarResultEl) return;
        showAlert('caesar-error', null);
        if (caesarResultEl.classList.contains('stale')) {
            showAlert('caesar-error', 'Cannot copy: input or shift changed. Encrypt or decrypt first.');
            return;
        }
        const textToCopy = caesarResultEl.textContent;
        if (!textToCopy || textToCopy === '-' || textToCopy === 'Result will appear here...') {
            showAlert('caesar-error', 'No valid cipher result to copy.');
            return;
        }
        copyToClipboard(textToCopy, btnCaesarCopy, 'caesar-error');
    });

    caesarTextInput?.addEventListener('input', () => markCaesarStale(true));
    caesarShiftInput?.addEventListener('input', () => markCaesarStale(true));

    // Caesar Shift Presets (scoped inside #crypto-module-content)
    cryptoRoot.querySelectorAll('[data-caesar-shift]').forEach(btn => {
        btn.addEventListener('click', () => {
            if (!caesarShiftInput) return;
            const shift = btn.getAttribute('data-caesar-shift');
            caesarShiftInput.value = shift;
            setActivePreset('[data-caesar-shift]', btn);
            processCaesar(true);
        });
    });

    // Caesar Text Presets (scoped inside #crypto-module-content)
    cryptoRoot.querySelectorAll('[data-caesar-text]').forEach(btn => {
        btn.addEventListener('click', () => {
            if (!caesarTextInput) return;
            caesarTextInput.value = btn.getAttribute('data-caesar-text');
            updateCaesarCharCount();
            setActivePreset('[data-caesar-text]', btn);
            processCaesar(true);
        });
    });

    // -------------------------------------------------------------------------
    // 1B. Caesar Cipher Brute-Force Demonstration (Shifts 0-25)
    // -------------------------------------------------------------------------
    const bruteforceTextInput = document.getElementById('bruteforce-text');
    const bruteforceCharCount = document.getElementById('bruteforce-char-count');
    const btnBruteforceRun = document.getElementById('btn-bruteforce-run');
    const btnBruteforceFromCaesar = document.getElementById('btn-bruteforce-from-caesar');
    const bruteforceLearningToggle = document.getElementById('bruteforce-learning-toggle');
    const bruteforceLearningPanel = document.getElementById('bruteforce-learning-panel');
    const bruteforceCandidatesList = document.getElementById('bruteforce-candidates-list');
    const bruteforceResultsCount = document.getElementById('bruteforce-results-count');
    const bruteforceSelectionSummary = document.getElementById('bruteforce-selection-summary');
    const bruteforceSelectionText = document.getElementById('bruteforce-selection-text');
    const btnBruteforceClearSelection = document.getElementById('btn-bruteforce-clear-selection');

    let lastBruteforceInput = null;
    let lastBruteforceCandidates = [];
    let selectedLikelyShift = null;

    function updateBruteforceCharCount() {
        if (bruteforceCharCount && bruteforceTextInput) {
            const len = bruteforceTextInput.value.length;
            bruteforceCharCount.textContent = `${len} character${len === 1 ? '' : 's'}`;
        }
    }

    function updateBruteforceSelectionSummary() {
        if (!bruteforceSelectionSummary || !bruteforceSelectionText) return;

        if (selectedLikelyShift === null) {
            bruteforceSelectionSummary.hidden = true;
            bruteforceSelectionText.replaceChildren();
            return;
        }

        const matched = lastBruteforceCandidates.find(c => c.shift === selectedLikelyShift);
        if (!matched) {
            bruteforceSelectionSummary.hidden = true;
            return;
        }

        const snippet = matched.text.length > 80 ? matched.text.slice(0, 80) + '...' : matched.text;
        bruteforceSelectionText.replaceChildren();

        const lead = document.createElement('strong');
        lead.textContent = `Student Selection — Shift ${matched.shift}: `;
        const codeEl = document.createElement('code');
        codeEl.textContent = snippet;
        const note = document.createElement('span');
        note.textContent = matched.shift === 0
            ? ' (Shift 0 keeps the input unchanged; verify whether the message was unencrypted.)'
            : ` (If this reads as valid plaintext, the original message was encrypted with shift +${matched.shift}.)`;

        bruteforceSelectionText.appendChild(lead);
        bruteforceSelectionText.appendChild(codeEl);
        bruteforceSelectionText.appendChild(note);
        bruteforceSelectionSummary.hidden = false;
    }

    function renderBruteforceCandidates() {
        if (!bruteforceCandidatesList) return;

        const learningModeOn = Boolean(bruteforceLearningToggle?.checked);
        bruteforceCandidatesList.replaceChildren();

        if (lastBruteforceCandidates.length === 0) {
            const emptyMsg = document.createElement('div');
            emptyMsg.className = 'bruteforce-empty-state';
            emptyMsg.textContent = 'Enter encrypted text and click "Test All 26 Shifts" to inspect all candidate decryptions.';
            bruteforceCandidatesList.appendChild(emptyMsg);
            if (bruteforceResultsCount) {
                bruteforceResultsCount.textContent = '0 candidates';
            }
            return;
        }

        if (bruteforceResultsCount) {
            bruteforceResultsCount.textContent = `${lastBruteforceCandidates.length} candidates`;
        }

        lastBruteforceCandidates.forEach(candidate => {
            const isSelected = selectedLikelyShift === candidate.shift;

            const row = document.createElement('div');
            row.className = `bruteforce-row${isSelected ? ' candidate-selected' : ''}`;
            row.setAttribute('data-shift', String(candidate.shift));

            const shiftCol = document.createElement('div');
            shiftCol.className = 'bruteforce-shift-col';

            const badge = document.createElement('span');
            badge.className = 'bruteforce-shift-badge';
            badge.textContent = `Shift ${candidate.shift}`;
            shiftCol.appendChild(badge);

            if (learningModeOn) {
                const mathNote = document.createElement('span');
                mathNote.className = 'bruteforce-shift-math';
                const inv = (26 - candidate.shift) % 26;
                mathNote.textContent = candidate.shift === 0
                    ? 'No shift (+0)'
                    : `-${candidate.shift} (≡ +${inv})`;
                shiftCol.appendChild(mathNote);
            }

            const textEl = document.createElement('div');
            textEl.className = 'bruteforce-candidate-text';
            textEl.textContent = candidate.text;

            const selectBtn = document.createElement('button');
            selectBtn.type = 'button';
            selectBtn.className = 'btn-mark-likely';
            selectBtn.setAttribute('aria-pressed', String(isSelected));
            selectBtn.setAttribute(
                'aria-label',
                `${isSelected ? 'Unmark' : 'Mark'} Shift ${candidate.shift} as likely plaintext`
            );
            selectBtn.textContent = isSelected ? 'Likely Plaintext' : 'Mark Likely';
            selectBtn.addEventListener('click', () => {
                selectedLikelyShift = selectedLikelyShift === candidate.shift ? null : candidate.shift;
                renderBruteforceCandidates();
                updateBruteforceSelectionSummary();
            });

            row.appendChild(shiftCol);
            row.appendChild(textEl);
            row.appendChild(selectBtn);
            bruteforceCandidatesList.appendChild(row);
        });
    }

    function markBruteforceStale() {
        updateBruteforceCharCount();
        setActivePreset('[data-bruteforce-sample]', null);
        showAlert('bruteforce-error', null);
        if (!bruteforceTextInput || bruteforceTextInput.value === lastBruteforceInput) {
            return;
        }
        selectedLikelyShift = null;
        lastBruteforceCandidates = [];
        updateBruteforceSelectionSummary();
        if (bruteforceCandidatesList) {
            bruteforceCandidatesList.replaceChildren();
            const staleNotice = document.createElement('div');
            staleNotice.className = 'bruteforce-empty-state';
            staleNotice.textContent = 'Ciphertext modified — click "Test All 26 Shifts" to generate updated candidates.';
            bruteforceCandidatesList.appendChild(staleNotice);
        }
        if (bruteforceResultsCount) {
            bruteforceResultsCount.textContent = 'Update needed';
        }
    }

    function processBruteForce() {
        if (!bruteforceTextInput || !bruteforceCandidatesList) return;
        showAlert('bruteforce-error', null);
        const cipherText = bruteforceTextInput.value;

        if (cipherText === '') {
            lastBruteforceInput = null;
            lastBruteforceCandidates = [];
            selectedLikelyShift = null;
            updateBruteforceSelectionSummary();
            renderBruteforceCandidates();
            showAlert('bruteforce-error', 'Please enter encrypted text to run a brute-force search.');
            return;
        }

        try {
            const candidates = cryptoModule.bruteForceCaesar(cipherText);
            lastBruteforceInput = cipherText;
            lastBruteforceCandidates = candidates;
            selectedLikelyShift = null;
            updateBruteforceSelectionSummary();
            renderBruteforceCandidates();
        } catch (err) {
            lastBruteforceCandidates = [];
            selectedLikelyShift = null;
            updateBruteforceSelectionSummary();
            renderBruteforceCandidates();
            showAlert('bruteforce-error', err.message || 'Unable to run brute-force search on this input.');
        }
    }

    btnBruteforceRun?.addEventListener('click', processBruteForce);

    btnBruteforceFromCaesar?.addEventListener('click', () => {
        if (!bruteforceTextInput || !caesarResultEl) return;
        const cipherOutput = caesarResultEl.textContent;
        if (!cipherOutput || cipherOutput === 'Result will appear here...') {
            showAlert('bruteforce-error', 'No Caesar cipher output available above yet. Encrypt a message first.');
            return;
        }
        bruteforceTextInput.value = cipherOutput;
        updateBruteforceCharCount();
        processBruteForce();
    });

    bruteforceTextInput?.addEventListener('input', markBruteforceStale);

    bruteforceLearningToggle?.addEventListener('change', () => {
        if (bruteforceLearningPanel) {
            bruteforceLearningPanel.hidden = !bruteforceLearningToggle.checked;
        }
        if (lastBruteforceCandidates.length > 0) {
            renderBruteforceCandidates();
        }
    });

    btnBruteforceClearSelection?.addEventListener('click', () => {
        selectedLikelyShift = null;
        renderBruteforceCandidates();
        updateBruteforceSelectionSummary();
    });

    cryptoRoot.querySelectorAll('[data-bruteforce-sample]').forEach(btn => {
        btn.addEventListener('click', () => {
            if (!bruteforceTextInput) return;
            bruteforceTextInput.value = btn.getAttribute('data-bruteforce-sample');
            updateBruteforceCharCount();
            setActivePreset('[data-bruteforce-sample]', btn);
            processBruteForce();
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
        setActivePreset('[data-sha256-sample]', null);
        showAlert('sha256-error', null);

        // If input text has changed from the last computed hash, cancel in-flight ops & invalidate display
        if (sha256TextInput.value !== lastHashedSha256Input) {
            currentSha256RequestId++;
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

    function updateSha256Feedback(text) {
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

        if (!isWebCryptoAvailable()) {
            lastHashedSha256Input = null;
            sha256ResultEl.classList.remove('stale');
            sha256ResultEl.textContent = '-';
            showAlert('sha256-error', 'Web Crypto API (crypto.subtle) is unavailable in this browser context.');
            renderWebCryptoUnavailableNotice(document.getElementById('sha256-feedback-body'), 'SHA-256 Hashing');
            return;
        }

        try {
            sha256ResultEl.classList.remove('stale');
            sha256ResultEl.textContent = 'Computing SHA-256 hash...';
            const hash = await cryptoModule.generateSha256(text);

            if (requestId !== currentSha256RequestId) {
                return;
            }

            sha256ResultEl.textContent = hash;
            lastHashedSha256Input = text;
            updateSha256Feedback(text);
        } catch (err) {
            if (requestId !== currentSha256RequestId) {
                return;
            }
            lastHashedSha256Input = null;
            sha256ResultEl.classList.remove('stale');
            sha256ResultEl.textContent = '-';
            const msg = err && err.message ? err.message : 'Failed to compute SHA-256 hash.';
            showAlert('sha256-error', msg);
            if (!isWebCryptoAvailable() || /crypto\.subtle/i.test(msg)) {
                renderWebCryptoUnavailableNotice(document.getElementById('sha256-feedback-body'), 'SHA-256 Hashing');
            }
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
        copyToClipboard(textToCopy, btnSha256Copy, 'sha256-error');
    });

    // When the user edits input text directly, mark stale so old hash never shows as current
    sha256TextInput?.addEventListener('input', markSha256Stale);

    // Transformation: Convert current input to lowercase
    btnSha256Lowercase?.addEventListener('click', () => {
        if (!sha256TextInput) return;
        sha256TextInput.value = sha256TextInput.value.toLowerCase();
        updateSha256CharCount();
        setActivePreset('[data-sha256-sample]', null);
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
        setActivePreset('[data-sha256-sample]', null);
        processSha256();
    });

    // Fixed test case presets (Empty String, Standard Pangram)
    cryptoRoot.querySelectorAll('[data-sha256-sample]').forEach(btn => {
        btn.addEventListener('click', () => {
            if (!sha256TextInput) return;
            sha256TextInput.value = btn.getAttribute('data-sha256-sample');
            updateSha256CharCount();
            setActivePreset('[data-sha256-sample]', btn);
            processSha256();
        });
    });

    // -------------------------------------------------------------------------
    // 2B. Hash Integrity Checker Controls & Dynamic Feedback
    // -------------------------------------------------------------------------
    const DEFAULT_INTEGRITY_SAMPLE = 'CYBERLAB Treasury Notice: Approve transfer of $250.00 to Account #4092.';
    const integrityOriginalInput = document.getElementById('integrity-original-text');
    const integrityModifiedInput = document.getElementById('integrity-modified-text');
    const integrityOriginalCount = document.getElementById('integrity-original-count');
    const integrityModifiedCount = document.getElementById('integrity-modified-count');
    const integrityOriginalHashEl = document.getElementById('integrity-original-hash');
    const integrityModifiedHashEl = document.getElementById('integrity-modified-hash');
    const integrityStatusBanner = document.getElementById('integrity-status-banner');
    const integrityStatusBadge = document.getElementById('integrity-status-badge');
    const integrityStatusDetail = document.getElementById('integrity-status-detail');
    const btnIntegrityVerify = document.getElementById('btn-integrity-verify');
    const btnIntegrityReset = document.getElementById('btn-integrity-reset');
    const btnIntegrityCopyOriginal = document.getElementById('btn-integrity-copy-original');
    const btnIntegrityCopyModified = document.getElementById('btn-integrity-copy-modified');

    let lastVerifiedOriginalText = null;
    let lastVerifiedModifiedText = null;
    let currentIntegrityRequestId = 0;

    function formatByteLabel(text) {
        const charLen = text.length;
        const byteLen = getUtf8ByteLength(text);
        return `${charLen} character${charLen === 1 ? '' : 's'} (${byteLen} byte${byteLen === 1 ? '' : 's'})`;
    }

    function updateIntegrityCounts() {
        if (integrityOriginalCount && integrityOriginalInput) {
            integrityOriginalCount.textContent = formatByteLabel(integrityOriginalInput.value);
        }
        if (integrityModifiedCount && integrityModifiedInput) {
            integrityModifiedCount.textContent = formatByteLabel(integrityModifiedInput.value);
        }
    }

    function setIntegrityStatus(state, badgeText, detailText) {
        if (!integrityStatusBanner || !integrityStatusBadge || !integrityStatusDetail) return;
        integrityStatusBanner.className = `integrity-status-banner ${state}`;
        integrityStatusBadge.textContent = badgeText;
        integrityStatusDetail.textContent = detailText;
    }

    function markIntegrityStale() {
        updateIntegrityCounts();
        if (!integrityOriginalInput || !integrityModifiedInput) return;

        const origText = integrityOriginalInput.value;
        const modText = integrityModifiedInput.value;

        if (origText === lastVerifiedOriginalText && modText === lastVerifiedModifiedText) {
            return;
        }

        // Cancel any in-flight async computation so stale results cannot overwrite modified state
        currentIntegrityRequestId++;
        showAlert('integrity-error', null);

        if (integrityOriginalHashEl) {
            integrityOriginalHashEl.classList.add('stale');
            integrityOriginalHashEl.textContent = 'Input modified — click "Verify Integrity" to recompute digest';
        }
        if (integrityModifiedHashEl) {
            integrityModifiedHashEl.classList.add('stale');
            integrityModifiedHashEl.textContent = 'Input modified — click "Verify Integrity" to recompute digest';
        }

        setIntegrityStatus(
            'status-pending',
            'PENDING VERIFICATION',
            'Content was edited. Click "Verify Integrity" to recompute both SHA-256 digests.'
        );

        const feedbackEl = document.getElementById('integrity-feedback-body');
        if (feedbackEl) {
            feedbackEl.innerHTML = `
                <p style="color: var(--crypto-text-muted); font-style: italic;">
                    Input content has changed (Original: ${escapeHtml(formatByteLabel(origText))}; Modified: ${escapeHtml(formatByteLabel(modText))}).
                    Click <strong>Verify Integrity</strong> to calculate updated SHA-256 digests and compare them.
                </p>
            `;
        }
    }

    function updateIntegrityFeedback(origText, modText, isMatch) {
        const feedbackEl = document.getElementById('integrity-feedback-body');
        if (!feedbackEl) return;

        const origSnippet = formatInputSnippet(origText, 40);
        const modSnippet = formatInputSnippet(modText, 40);
        const origStats = formatByteLabel(origText);
        const modStats = formatByteLabel(modText);

        if (isMatch) {
            const emptyNote = origText === ''
                ? '<p><strong>Empty String Behavior:</strong> Even with 0 characters (0 bytes), SHA-256 deterministically computes the exact standard 64-character digest for both empty inputs.</p>'
                : '';

            feedbackEl.innerHTML = `
                <p>
                    <strong>Integrity Confirmed (INTACT / MATCH):</strong> Both the original baseline
                    (<code>"${origSnippet}"</code> &mdash; ${escapeHtml(origStats)}) and the received content
                    (<code>"${modSnippet}"</code> &mdash; ${escapeHtml(modStats)}) produced byte-for-byte identical
                    256-bit SHA-256 digests.
                </p>
                ${emptyNote}
                <div class="wrap-notice notice-emerald">
                    <span>&bull;</span>
                    <div>
                        <strong>Try Tampering:</strong> Change a single letter, add one trailing space, press Enter to
                        add a newline, or swap a symbol in Modified Content and click <strong>Verify Integrity</strong>
                        again to watch both digests diverge immediately.
                    </div>
                </div>
            `;
            return;
        }

        const whitespaceOnlyDiff = origText.trim() === modText.trim();
        const extraWhitespaceHint = whitespaceOnlyDiff
            ? `<div class="wrap-notice">
                    <span>&bull;</span>
                    <div>
                        <strong>Whitespace &amp; Newline Sensitivity:</strong> Notice that the visible words appear
                        identical, yet trailing spaces or newline characters (shown as badges above) changed the
                        underlying UTF-8 bytes and produced a completely different digest.
                    </div>
               </div>`
            : '';

        feedbackEl.innerHTML = `
            <p>
                <strong>Modification Detected (TAMPERED / MISMATCH):</strong> Original
                (<code>"${origSnippet}"</code> &mdash; ${escapeHtml(origStats)}) and Modified
                (<code>"${modSnippet}"</code> &mdash; ${escapeHtml(modStats)}) produced completely unrelated 64-character
                SHA-256 digests.
            </p>
            <p>
                <strong>Why Small Changes Produce Different Digests:</strong> SHA-256 processes the exact raw UTF-8 byte
                sequence bit by bit across 64 nonlinear compression rounds. Flipping even one bit—such as changing one
                character, adding a space, inserting a newline, or editing multi-byte Unicode text—triggers the avalanche
                effect so the resulting fingerprint no longer matches.
            </p>
            ${extraWhitespaceHint}
        `;
    }

    async function processIntegrityCheck() {
        if (!integrityOriginalInput || !integrityModifiedInput || !integrityOriginalHashEl || !integrityModifiedHashEl) return;
        showAlert('integrity-error', null);

        const origText = integrityOriginalInput.value;
        const modText = integrityModifiedInput.value;

        if (typeof origText !== 'string' || typeof modText !== 'string') {
            showAlert('integrity-error', 'Both inputs must be valid text strings.');
            return;
        }

        const requestId = ++currentIntegrityRequestId;

        if (!isWebCryptoAvailable()) {
            lastVerifiedOriginalText = null;
            lastVerifiedModifiedText = null;
            integrityOriginalHashEl.classList.remove('stale');
            integrityModifiedHashEl.classList.remove('stale');
            integrityOriginalHashEl.textContent = '-';
            integrityModifiedHashEl.textContent = '-';
            setIntegrityStatus('status-tampered', 'UNAVAILABLE', 'Web Crypto API (crypto.subtle) is unavailable in this browser context.');
            showAlert('integrity-error', 'Web Crypto API (crypto.subtle) is unavailable in this browser context.');
            renderWebCryptoUnavailableNotice(document.getElementById('integrity-feedback-body'), 'Hash Integrity Checker');
            return;
        }

        try {
            integrityOriginalHashEl.classList.remove('stale');
            integrityModifiedHashEl.classList.remove('stale');
            integrityOriginalHashEl.textContent = 'Computing SHA-256 hash...';
            integrityModifiedHashEl.textContent = 'Computing SHA-256 hash...';
            setIntegrityStatus('status-pending', 'COMPUTING', 'Generating SHA-256 digests via Web Crypto API...');

            const [origHash, modHash] = await Promise.all([
                cryptoModule.generateSha256(origText),
                cryptoModule.generateSha256(modText)
            ]);

            if (requestId !== currentIntegrityRequestId) {
                return;
            }

            integrityOriginalHashEl.textContent = origHash;
            integrityModifiedHashEl.textContent = modHash;
            lastVerifiedOriginalText = origText;
            lastVerifiedModifiedText = modText;

            const isMatch = origHash === modHash;
            if (isMatch) {
                setIntegrityStatus(
                    'status-intact',
                    'INTACT / MATCH',
                    'Both SHA-256 digests match identically. No alterations were detected between the two inputs.'
                );
            } else {
                setIntegrityStatus(
                    'status-tampered',
                    'TAMPERED / MISMATCH',
                    'SHA-256 digests do not match. The modified content differs from the original baseline.'
                );
            }

            updateIntegrityFeedback(origText, modText, isMatch);
        } catch (err) {
            if (requestId !== currentIntegrityRequestId) {
                return;
            }
            lastVerifiedOriginalText = null;
            lastVerifiedModifiedText = null;
            integrityOriginalHashEl.classList.remove('stale');
            integrityModifiedHashEl.classList.remove('stale');
            integrityOriginalHashEl.textContent = '-';
            integrityModifiedHashEl.textContent = '-';
            const msg = err && err.message ? err.message : 'Failed to compute SHA-256 integrity digests.';
            setIntegrityStatus('status-tampered', 'ERROR', 'Unable to verify integrity due to a hashing error.');
            showAlert('integrity-error', msg);
            if (!isWebCryptoAvailable() || /crypto\.subtle/i.test(msg)) {
                renderWebCryptoUnavailableNotice(document.getElementById('integrity-feedback-body'), 'Hash Integrity Checker');
            }
        }
    }

    function copyIntegrityDigest(hashEl, buttonEl) {
        if (!hashEl) return;
        showAlert('integrity-error', null);
        if (hashEl.classList.contains('stale')) {
            showAlert('integrity-error', 'Cannot copy: input content has changed. Click "Verify Integrity" first.');
            return;
        }
        const digest = hashEl.textContent.trim();
        if (!digest || digest === '-' || digest.startsWith('Computing') || digest.startsWith('Input modified')) {
            showAlert('integrity-error', 'No valid SHA-256 digest available to copy.');
            return;
        }
        copyToClipboard(digest, buttonEl, 'integrity-error');
    }

    btnIntegrityVerify?.addEventListener('click', processIntegrityCheck);

    btnIntegrityReset?.addEventListener('click', () => {
        if (!integrityOriginalInput || !integrityModifiedInput) return;
        integrityOriginalInput.value = DEFAULT_INTEGRITY_SAMPLE;
        integrityModifiedInput.value = DEFAULT_INTEGRITY_SAMPLE;
        updateIntegrityCounts();
        processIntegrityCheck();
    });

    btnIntegrityCopyOriginal?.addEventListener('click', () => {
        copyIntegrityDigest(integrityOriginalHashEl, btnIntegrityCopyOriginal);
    });

    btnIntegrityCopyModified?.addEventListener('click', () => {
        copyIntegrityDigest(integrityModifiedHashEl, btnIntegrityCopyModified);
    });

    integrityOriginalInput?.addEventListener('input', markIntegrityStale);
    integrityModifiedInput?.addEventListener('input', markIntegrityStale);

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

    let lastAvalancheInput1 = null;
    let lastAvalancheInput2 = null;
    let currentAvalancheRequestId = 0;

    function resetAvalancheDisplay(streamMessage, isStale) {
        if (avalancheHash1Stream) {
            avalancheHash1Stream.classList.toggle('stale', isStale);
            avalancheHash1Stream.textContent = streamMessage;
        }
        if (avalancheHash2Stream) {
            avalancheHash2Stream.classList.toggle('stale', isStale);
            avalancheHash2Stream.textContent = streamMessage;
            avalancheHash2Stream.removeAttribute('aria-label');
        }
        if (statBitsDiffEl) statBitsDiffEl.textContent = '0 / 256';
        if (statBitPercentEl) statBitPercentEl.textContent = '0%';
        if (statHexDiffEl) statHexDiffEl.textContent = '0 / 64';
        if (statHexPercentEl) statHexPercentEl.textContent = isStale ? 'Update needed' : '0% character change';
        if (avalancheGaugeFill) avalancheGaugeFill.style.width = '0%';
    }

    function markAvalancheStale() {
        if (!avalancheInput1 || !avalancheInput2) return;
        setActivePreset('[data-avalanche-pair]', null);
        showAlert('avalanche-error', null);

        if (avalancheInput1.value === lastAvalancheInput1 && avalancheInput2.value === lastAvalancheInput2) {
            return;
        }

        currentAvalancheRequestId++;
        resetAvalancheDisplay('Inputs modified — click "Analyze Hash Differences" to recompute', true);

        const feedbackEl = document.getElementById('avalanche-feedback-body');
        if (feedbackEl) {
            feedbackEl.innerHTML = `
                <p style="color: var(--crypto-text-muted); font-style: italic;">
                    Message A or Message B was modified. Click <strong>Analyze Hash Differences</strong> to compute
                    updated SHA-256 digests and bit-level diffusion metrics.
                </p>
            `;
        }
    }

    function updateAvalancheFeedback(text1, text2, diff) {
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

        if (!isWebCryptoAvailable()) {
            lastAvalancheInput1 = null;
            lastAvalancheInput2 = null;
            resetAvalancheDisplay('-', false);
            showAlert('avalanche-error', 'Web Crypto API (crypto.subtle) is unavailable in this browser context.');
            renderWebCryptoUnavailableNotice(document.getElementById('avalanche-feedback-body'), 'Avalanche Effect Visualizer');
            return;
        }

        try {
            avalancheHash1Stream.classList.remove('stale');
            avalancheHash2Stream.classList.remove('stale');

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
            avalancheHash2Stream.setAttribute(
                'aria-label',
                `Hash Digest B: ${diff.differingHexChars} of 64 hex characters and ${diff.differingBits} of 256 bits differ from Hash Digest A.`
            );

            lastAvalancheInput1 = text1;
            lastAvalancheInput2 = text2;

            // Update stats cards
            statBitsDiffEl.textContent = `${diff.differingBits} / ${diff.totalBits}`;
            statBitPercentEl.textContent = `${diff.bitChangePercent.toFixed(1)}%`;
            statHexDiffEl.textContent = `${diff.differingHexChars} / 64`;
            statHexPercentEl.textContent = `${diff.hexCharChangePercent.toFixed(1)}% characters altered`;

            // Update visual progress gauge (clamped to 100%)
            const width = Math.min(Math.max(diff.bitChangePercent, 0), 100);
            avalancheGaugeFill.style.width = `${width}%`;

            // Update dynamic educational feedback
            updateAvalancheFeedback(text1, text2, diff);
        } catch (err) {
            if (requestId !== currentAvalancheRequestId) {
                return;
            }
            lastAvalancheInput1 = null;
            lastAvalancheInput2 = null;
            resetAvalancheDisplay('-', false);
            const msg = err && err.message ? err.message : 'Failed to analyze avalanche effect.';
            showAlert('avalanche-error', msg);
            if (!isWebCryptoAvailable() || /crypto\.subtle/i.test(msg)) {
                renderWebCryptoUnavailableNotice(document.getElementById('avalanche-feedback-body'), 'Avalanche Effect Visualizer');
            }
        }
    }

    btnAvalancheCompare?.addEventListener('click', processAvalanche);
    avalancheInput1?.addEventListener('input', markAvalancheStale);
    avalancheInput2?.addEventListener('input', markAvalancheStale);

    // Avalanche Scenario Presets (scoped inside #crypto-module-content)
    cryptoRoot.querySelectorAll('[data-avalanche-pair]').forEach(btn => {
        btn.addEventListener('click', () => {
            if (!avalancheInput1 || !avalancheInput2) return;
            const pair = btn.getAttribute('data-avalanche-pair').split('|');
            if (pair.length === 2) {
                avalancheInput1.value = pair[0];
                avalancheInput2.value = pair[1];
                setActivePreset('[data-avalanche-pair]', btn);
                processAvalanche();
            }
        });
    });

    // -------------------------------------------------------------------------
    // Accessibility Initialization (Runtime Attributes Without Modifying HTML)
    // -------------------------------------------------------------------------
    [
        caesarResultEl,
        sha256ResultEl,
        integrityOriginalHashEl,
        integrityModifiedHashEl,
        avalancheHash1Stream,
        avalancheHash2Stream
    ].forEach(el => {
        if (el && !el.hasAttribute('aria-live')) {
            el.setAttribute('aria-live', 'polite');
        }
    });

    cryptoRoot.querySelectorAll('.chip-btn[data-caesar-shift], .chip-btn[data-caesar-text], .chip-btn[data-bruteforce-sample], .chip-btn[data-sha256-sample], .chip-btn[data-avalanche-pair]').forEach(btn => {
        if (!btn.hasAttribute('aria-pressed')) {
            btn.setAttribute('aria-pressed', 'false');
        }
    });

    // -------------------------------------------------------------------------
    // Initial Evaluation: Populate live calculations on page load
    // -------------------------------------------------------------------------
    updateCaesarCharCount();
    updateBruteforceCharCount();
    updateSha256CharCount();
    updateIntegrityCounts();
    processCaesar(true);
    processBruteForce();
    processSha256();
    processIntegrityCheck();
    processAvalanche();
});
