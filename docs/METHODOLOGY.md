# Cybersecurity and ML methodology

## Assessment process
1. **Scope** – written authorization, networks, dates.
2. **Discover** – observe broadcast information and inventory your devices.
3. **Assess** – apply configuration rules and the router self-check.
4. **Report** – prioritise by severity.
5. **Remediate and rescan.**

## Scoring
Each network starts at 100 and loses fixed penalties (`security_auditor/auditor.py`, `RULES`),
floored at 0. Penalties are project judgments informed by common hardening guidance (deprecate
WEP/TKIP, prefer WPA3, disable WPS, enable PMF). They are not a CVSS score or a formal standard.

## Password estimate
- Naive entropy: `length x log2(alphabet)`.
- Pattern entropy: dynamic programming finds the cheapest mix of common passwords, words, letter
  substitutions, keyboard walks, sequences, repeats, years and random characters.
- Crack times assume an average of half the space at **illustrative** rates of 1e5/s (WPA2) and
  1e10/s (fast hash). Real rates vary with hardware.
- Weakness: the word lists are small, so passwords using unlisted names or words are overrated.

## Machine learning
- 6,000 synthetic samples, three balanced classes, labelled by generation recipe, with
  deliberate overlap between classes. Fixed seed 42.
- 17 engineered features. Stratified 80/20 split plus 5-fold cross-validation on the training set.
- Decision Tree (depth 10) and Random Forest (80 trees, depth 12).
- Metrics, confusion matrices and feature importance: `ai_engine/models/metrics.json`.
- **Threats to validity:** the pattern features share word lists with the generator, so results
  are optimistic. No real-world human password evaluation was done.
- **Final verdict:** the lower of the entropy rule and the Random Forest; under 8 characters or a
  listed common password is always Weak.

## WPA2 simulation
Each fake network derives `PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iterations, 32 bytes)`,
checked against the IEEE 802.11i test vector. Guesses are compared with that key directly instead
of verifying a captured handshake MIC. The dictionary is small and ordered for teaching, so the
weak samples are chosen to fall within it. Measured speed is for Python on your CPU; the
100,000 guesses/s estimate illustrates stronger hardware.
