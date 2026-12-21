# PassGuard — Password Strength Rules in Python

**PassGuard** is a beginner-friendly command-line password strength evaluator built in Python for **Week 1 of the SkillMe Cybersecurity Internship**. It scores a password locally against standard complexity rules, classifies it as **Weak**, **Medium**, or **Strong**, and gives clear, actionable tips for every missing rule — without displaying or saving the entered password.

- **Live Browser Preview (Optional Client-Side Demo):** https://vinaya25042007-cpu.github.io/PassGuard/
- **Demonstration Video:** [`screenshots/PassGuard-Demo.mp4`](screenshots/PassGuard-Demo.mp4) (40.7s walkthrough of the local Python CLI + live deployed preview)

---

## Project Objective

Build a secure, local Python CLI utility that:

1. Accepts password input safely with hidden typing (`getpass.getpass()`).
2. Evaluates password length and character-class diversity using modular check functions.
3. Combines individual checks into a total score out of 100 and assigns a strength rating (`Weak`, `Medium`, or `Strong`).
4. Explains exactly how to strengthen a password for every missing rule.

---

## Features

### Mandatory Core Features

- **Hidden Password Input:** Uses Python's `getpass.getpass()` so characters are never echoed on screen while typing.
- **Privacy by Design:** Never displays, logs, or saves the entered password — outputs only the score, strength classification, and improvement tips.
- **Modular Rule Checks:** Separate, dedicated functions in [`passguard.py`](passguard.py):
  - `check_length(pw)` — Awards `0` pts (`< 8` chars), `20` pts (`8–11` chars), or `40` pts (`12+` chars).
  - `check_lowercase(pw)` — Awards `15` pts for at least one lowercase letter (`a–z`).
  - `check_uppercase(pw)` — Awards `15` pts for at least one uppercase letter (`A–Z`).
  - `check_digits(pw)` — Awards `15` pts for at least one digit (`0–9`).
  - `check_symbols(pw)` — Awards `15` pts for at least one special symbol (e.g., `!`, `@`, `#`, `$`, `%`).
- **Total Score & Classification:** Combines all rule scores (`0–100`) and classifies passwords as:
  - **Weak:** `0–60`
  - **Medium:** `61–89`
  - **Strong:** `90–100`
- **Rule-Specific Feedback:** Lists a clear improvement tip for every missing requirement.

### Optional Stretch Goal (Completed)

- **Common-Password List Check:** Loads a small local dictionary of well-known weak sample passwords from [`common_passwords.txt`](common_passwords.txt) (`load_common_passwords()` and `is_common_password()`). Any matching password is **immediately classified as `Weak`** and receives a tip advising against commonly used passwords.
- **Graceful Fallback:** If `common_passwords.txt` is absent, PassGuard continues running all mandatory rule checks normally.

---

## Technology Used

- **Language:** Python 3 (tested on Python 3.14.7)
- **Standard Library Modules:**
  - `getpass` — Hidden terminal password input
  - `pathlib` — Cross-platform file path handling for the optional dictionary
  - `unittest` / `unittest.mock` / `io` — Automated local testing
- **Environment & Version Control:** Python `venv`, Git, GitHub

---

## Folder Structure

```text
PassGuard/
├── .gitignore
├── README.md
├── passguard.py
├── common_passwords.txt      # Optional stretch goal: sample common weak passwords
├── screenshots/
│   ├── README.md             # Guide and index for genuine demo screenshots and video
│   ├── PassGuard-Demo.mp4    # 40.7s demonstration video (CLI + live GitHub Pages demo)
│   ├── weak-example.png      # Fictional Weak password demo (abc123)
│   ├── medium-example.png    # Fictional Medium password demo (Pass1234)
│   └── strong-example.png    # Fictional Strong password demo (CyberGuard#2026)
└── tests/
    └── test_passguard.py     # Unit tests for mandatory rules, stretch goal, and privacy
```

> **Note:** The local `.venv/` virtual environment folder is intentionally excluded from Git via `.gitignore`.

---

## Prerequisites

- **Python 3.10+** installed and added to `PATH`
- **Git** (optional, for cloning and pushing to GitHub)
- A terminal (PowerShell, Command Prompt, Windows Terminal, macOS Terminal, or Linux shell)

---

## Environment Setup Instructions

1. **Clone or open the project folder:**

   ```bash
   git clone https://github.com/vinaya25042007-cpu/PassGuard.git
   cd PassGuard
   ```

2. **Create a Python virtual environment:**

   - **Windows (PowerShell):**
     ```powershell
     python -m venv .venv
     ```
   - **macOS / Linux:**
     ```bash
     python3 -m venv .venv
     ```

3. **Activate the virtual environment:**

   - **Windows (PowerShell):**
     ```powershell
     .\.venv\Scripts\Activate.ps1
     ```
     *(If PowerShell blocks script execution, you can run `.\.venv\Scripts\python.exe passguard.py` directly.)*
   - **macOS / Linux:**
     ```bash
     source .venv/bin/activate
     ```

No third-party `pip` packages are required — PassGuard uses only Python's standard library.

---

## How to Run the Project

With your virtual environment active, run:

```bash
python passguard.py
```

Type a **fictional test password** when prompted (nothing will appear on screen while you type, because `getpass.getpass()` hides input) and press **Enter**.

### Running Automated Unit Tests

```bash
python -m unittest discover -s tests -v
```

All 15 unit tests verify the mandatory scoring functions, strength classifications, improvement tips, optional common-password check, and privacy behavior (`getpass` usage and zero password leakage).

---

## Genuine Sample Results

The following outputs were captured by executing `passguard.py` inside the project virtual environment using **fictional sample passwords only**:

### 1. Weak Sample (`abc123`)

```text
Enter password to check (input hidden): 

--- PassGuard Result ---
Score: 30/100
Strength: Weak
Improvement Tips:
  - Use at least 8 characters (12 or more characters is strongly recommended).
  - Add at least one uppercase letter (A-Z).
  - Add at least one special symbol (e.g., !, @, #, $, %, &).
  - Avoid commonly used passwords (matched common-password list); choose a unique passphrase.
```

### 2. Medium Sample (`Pass1234`)

```text
Enter password to check (input hidden): 

--- PassGuard Result ---
Score: 65/100
Strength: Medium
Improvement Tips:
  - Increase length to at least 12 characters for full length points and Strong status.
  - Add at least one special symbol (e.g., !, @, #, $, %, &).
```

### 3. Strong Sample (`CyberGuard#2026`)

```text
Enter password to check (input hidden): 

--- PassGuard Result ---
Score: 100/100
Strength: Strong
Improvement Tips:
  - None. Your password meets all checked strength rules.
```

### 4. Optional Stretch Goal Sample (`password123`)

```text
Enter password to check (input hidden): 

--- PassGuard Result ---
Score: 40/100
Strength: Weak
Improvement Tips:
  - Increase length to at least 12 characters for full length points and Strong status.
  - Add at least one uppercase letter (A-Z).
  - Add at least one special symbol (e.g., !, @, #, $, %, &).
  - Avoid commonly used passwords (matched common-password list); choose a unique passphrase.
```

---

## Screenshots & Demonstration Video

- **Demonstration Video (40.7s MP4):** [`screenshots/PassGuard-Demo.mp4`](screenshots/PassGuard-Demo.mp4) — Combines the genuine local PowerShell CLI run (`passguard.py` with `getpass.getpass()`) and the live GitHub Pages client-side preview using fictional sample passwords only.

Genuine terminal screenshots from running `passguard.py` locally with hidden input (`getpass.getpass()`) and fictional sample passwords:

### Weak Password (`abc123`)

![Weak password check showing score 30/100 and improvement tips](screenshots/weak-example.png)

### Medium Password (`Pass1234`)

![Medium password check showing score 65/100 and improvement tips](screenshots/medium-example.png)

### Strong Password (`CyberGuard#2026`)

![Strong password check showing score 100/100](screenshots/strong-example.png)

---

## Learning Outcomes

- Designing modular Python functions (`check_length`, `check_lowercase`, `check_uppercase`, `check_digits`, `check_symbols`) with clear responsibilities.
- Protecting sensitive terminal input using `getpass.getpass()` and avoiding accidental exposure in output or files.
- Translating password security policies (length, character diversity, common-password screening) into transparent scoring rules and user guidance.
- Setting up isolated Python virtual environments (`venv`), `.gitignore` rules, unit tests with `unittest`, and portfolio-grade documentation.

---

## Ethical-Use Disclaimer

Scanning or attacking systems you do not own or have written permission to test is illegal. This project only runs on your own machine.

**PassGuard** is built strictly for **educational purposes** to help learners understand how password strength rules work locally. Always test only with fictional sample inputs and never enter real personal passwords during demonstrations or recordings.

---

## Future Improvements

- Estimate password entropy alongside rule-based scoring.
- Support passphrases (e.g., multi-word length bonuses) and sequential/repeated-character detection (`1111`, `abcd`).
- Add optional colorized CLI output while preserving hidden input and zero password logging.
- Integrate a larger, curated local blocklist of leaked/common patterns for offline testing.
