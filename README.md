# PassGuard — Password Strength & Breach Checker

**PassGuard** is a Python command-line password strength evaluator and pattern checker built for **Week 1 & Week 2 of the SkillMe Cybersecurity Internship**. It evaluates passwords locally using character rules, Shannon-style pool entropy (`length * log2(pool_size)`), common-password screening (`common.txt`), pattern detection (keyboard sequences, repeated characters, and years), and optional plain-English crack-time estimation — without ever displaying or saving the entered password.

- **Live Interactive Preview (GitHub Pages):** https://vinaya25042007-cpu.github.io/PassGuard/
- **Demonstration Video (MP4):** [`screenshots/PassGuard-Demo.mp4`](screenshots/PassGuard-Demo.mp4)

---

## Project Objective

Build a modular, test-verified local Python CLI tool that:

1. Accepts password input safely with hidden typing (`getpass.getpass()`) and never displays or stores the password.
2. Scores length and character-class diversity (`Weak`, `Medium`, `Strong`) and prints clear improvement tips for every missing rule.
3. Estimates password entropy in **bits** using `length * log2(pool_size)`.
4. Flags predictable patterns — common passwords/words in `common.txt`, keyboard/numeric sequences (`qwerty`, `1234`), repeated characters (`aaa`, `111`), and calendar years (`2004`, `2024`) — lowering the score even when a password is long.
5. Verifies all logic with an automated `pytest` test suite (`tests/test_passguard.py`).

---

## Features

### Week 1 Core Features

- **Hidden Password Input:** Uses Python's `getpass.getpass()` so keystrokes are hidden while typing.
- **Privacy by Design:** Never displays, logs, or saves the entered password — outputs only score, strength rating, entropy, flags, guess-time estimate, and tips.
- **Modular Rule Checks in [`passguard.py`](passguard.py):**
  - `check_length(pw)` — `0` pts (`< 8`), `20` pts (`8–11`), or `40` pts (`12+`).
  - `check_lowercase(pw)` — `15` pts for `a–z`.
  - `check_uppercase(pw)` — `15` pts for `A–Z`.
  - `check_digits(pw)` — `15` pts for `0–9`.
  - `check_symbols(pw)` — `15` pts for special symbols (`!`, `@`, `#`, `$`, `%`, etc.).
- **Base Score & Classification (`0–100`):** `Weak` (`0–60`), `Medium` (`61–89`), `Strong` (`90–100`). Week 1 scores stay unchanged unless a Week 2 check applies.

### Week 2 Additions (Entropy, Common Words, Patterns & Pytest)

- **Entropy in Bits (`estimate_entropy` / `calculate_pool_size`):** Estimates guessing difficulty in bits via `length * log2(pool_size)`.
- **Common Password & Word Check (`common.txt`):** Converts input to lowercase before checking exact matches (`is_common_password`) and embedded dictionary words (`find_common_words`) against [`common.txt`](common.txt). Exact matches are immediately classified as `Weak` (score capped at `40`).
- **Pattern Detection (`analyze_patterns`):**
  - `detect_keyboard_sequences(pw)` — Forward/reverse keyboard rows (`qwerty`, `asdf`, `zxcv`) and numeric/alpha runs (`1234`, `abcd`).
  - `detect_repeated_characters(pw)` — Repeated consecutive characters (`aaa`, `1111`).
  - `detect_years(pw)` — 4-digit calendar years (`1900–2099`, such as `2004` or `2024`).
- **Score Adjustment on Patterns:** Detected patterns deduct points (`-25` embedded common word, `-20` sequence, `-20` repeated chars, `-15` year) so long patterned passwords like `Password2024!` drop below `Strong`.
- **Automated Testing (`pytest`):** 16 tests in [`tests/test_passguard.py`](tests/test_passguard.py) covering Weak, Medium, and Strong cases, `Password2024!`, entropy math, pattern penalties, crack-time estimation, and `getpass` privacy.

### Optional Stretch Goal (Completed)

- **Plain-English Guess Time (`estimate_crack_time` / `format_duration`):** Estimates average brute-force guess time at a configurable rate (`--guesses-per-second`, default `1,000,000,000` guesses/sec) and prints it in plain English, noting when patterns or `common.txt` matches make cracking dramatically faster.

---

## Technology Used

- **Language:** Python 3 (tested on Python 3.14.7)
- **Standard Library:** `getpass`, `math`, `re`, `argparse`, `dataclasses`, `pathlib`
- **Testing:** `pytest` (`9.2.0`)
- **Environment & Deployment:** Python `venv`, Git, GitHub, and GitHub Pages (`gh-pages` client-side preview)

---

## Folder Structure

```text
PassGuard/
├── .gitignore
├── README.md
├── passguard.py
├── common.txt                    # Common weak passwords & dictionary words (lowercase)
├── requirements.txt              # Project dependencies (pytest)
├── screenshots/
│   ├── README.md                 # Index of genuine screenshots and demo video
│   ├── PassGuard-Demo.mp4        # Demonstration video (CLI + pytest + GitHub Pages)
│   ├── weak-example.png          # Weak sample (abc123 -> 30/100 Weak)
│   ├── medium-example.png        # Medium sample (CyberPass89 -> 65/100 Medium)
│   ├── pattern-flag-example.png  # Flagged sample (Password2024! -> 60/100 Weak)
│   ├── strong-example.png        # Strong sample (Cyber!Shield#94Mx -> 100/100 Strong)
│   └── pytest-results.png        # Live pytest -v output (16 passed)
└── tests/
    └── test_passguard.py         # 16 automated pytest unit tests
```

---

## Prerequisites

- **Python 3.10+** installed and added to `PATH`
- **Git** (for cloning)
- A terminal (PowerShell, Command Prompt, Windows Terminal, macOS Terminal, or Linux shell)

---

## Environment Setup Instructions

1. **Clone the repository:**

   ```bash
   git clone https://github.com/vinaya25042007-cpu/PassGuard.git
   cd PassGuard
   ```

2. **Create and activate a Python virtual environment:**

   - **Windows (PowerShell):**
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
     *(If PowerShell blocks script execution, invoke `.\.venv\Scripts\python.exe` and `.\.venv\Scripts\pytest.exe` directly.)*
   - **macOS / Linux:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```

3. **Install dependencies (`pytest`):**

   ```bash
   pip install -r requirements.txt
   ```

---

## How to Run the Project

Run PassGuard interactively (typing remains hidden via `getpass.getpass()`):

```bash
python passguard.py
```

Optional stretch goal — specify a custom guesses-per-second rate (e.g., `10000`):

```bash
python passguard.py --guesses-per-second 10000
```

Run the automated test suite:

```bash
pytest -v
```

---

## Genuine Sample Results

All outputs below were captured locally inside `.venv` using **fictional sample passwords only**:

### 1. Weak Sample (`abc123`) — Week 1 Score Preserved

```text
Enter password to check (input hidden): 

--- PassGuard Result ---
Score: 30/100
Strength: Weak
Estimated Entropy: 31.02 bits
Estimated Guess Time (at 1,000,000,000 guesses/sec): instant (matched common.txt list)
Pattern Flags:
  - Exact match on common password list (common.txt)
Improvement Tips:
  - Use at least 8 characters (12 or more characters is strongly recommended).
  - Add at least one uppercase letter (A-Z).
  - Add at least one special symbol (e.g., !, @, #, $, %, &).
  - Avoid commonly used passwords (matched common.txt); choose a unique passphrase.
```

### 2. Medium Sample (`CyberPass89`) — Week 1 Score Preserved

```text
Enter password to check (input hidden): 

--- PassGuard Result ---
Score: 65/100
Strength: Medium
Estimated Entropy: 65.50 bits
Estimated Guess Time (at 1,000,000,000 guesses/sec): about 826.7 years
Improvement Tips:
  - Increase length to at least 12 characters for full length points and Strong status.
  - Add at least one special symbol (e.g., !, @, #, $, %, &).
```

### 3. Week 2 Pattern-Flagged Sample (`Password2024!`)

```text
Enter password to check (input hidden): 

--- PassGuard Result ---
Score: 60/100
Strength: Weak
Estimated Entropy: 85.21 bits
Estimated Guess Time (at 1,000,000,000 guesses/sec): about 709.0 million years (brute-force estimate; much faster due to patterns)
Pattern Flags:
  - Common word pattern detected (from common.txt)
  - Year pattern detected (4-digit calendar year)
Improvement Tips:
  - Replace common dictionary words with unrelated random words.
  - Avoid using recognizable years (such as 2004 or 2024) in your password.
```

### 4. Strong Sample (`Cyber!Shield#94Mx`)

```text
Enter password to check (input hidden): 

--- PassGuard Result ---
Score: 100/100
Strength: Strong
Estimated Entropy: 111.43 bits
Estimated Guess Time (at 1,000,000,000 guesses/sec): over 1 quadrillion years
Improvement Tips:
  - None. Your password meets all checked rules and pattern checks.
```

---

## Screenshots & Demonstration Video

- **Demo Video:** [`screenshots/PassGuard-Demo.mp4`](screenshots/PassGuard-Demo.mp4) (covers local CLI execution, `pytest -v`, and the live GitHub Pages preview using fictional passwords only).

### Weak (`abc123`)

![Weak password check showing score 30/100 and common.txt match](screenshots/weak-example.png)

### Medium (`CyberPass89`)

![Medium password check showing score 65/100 and entropy](screenshots/medium-example.png)

### Flagged Common Word & Year (`Password2024!`)

![Pattern-flagged check showing common word and year detection lowering score to 60/100](screenshots/pattern-flag-example.png)

### Strong (`Cyber!Shield#94Mx`)

![Strong password check showing score 100/100 and 111.43 bits entropy](screenshots/strong-example.png)

### Automated Test Results (`pytest -v`)

![Pytest verbose output showing 16 passing tests](screenshots/pytest-results.png)

---

## Learning Outcomes

- Estimating password guessing difficulty in bits (`length * log2(pool_size)`) and understanding why predictable patterns weaken high-entropy-looking passwords.
- Detecting keyboard sequences (`qwerty`, `1234`), repeated characters (`aaa`), calendar years (`2004`, `2024`), and lowercase common words from `common.txt`.
- Refactoring security logic into small, pure, testable functions and validating behavior with `pytest -v`.
- Protecting sensitive CLI input with `getpass.getpass()`, configuring `.venv` and `.gitignore`, and publishing a portfolio demo via GitHub Pages.

---

## Ethical-Use Disclaimer

Scanning or attacking systems you do not own or have written permission to test is illegal. This project only runs on your own machine.

**PassGuard** is built strictly for **educational purposes** to demonstrate password hygiene, entropy estimation, and defensive pattern detection locally. Always use fictional sample passwords when testing or recording demonstrations.

---

## Future Improvements

- Add optional passphrase word-list checking (e.g., Diceware-style multi-word scoring).
- Detect leetspeak substitutions (e.g., `p@ssw0rd`) alongside lowercase dictionary matching.
- Support optional offline k-anonymity breach-check APIs (only with explicit user opt-in and local SHA-1 prefix hashing).
