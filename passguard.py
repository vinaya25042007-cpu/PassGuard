"""PassGuard: Educational CLI password strength evaluator.

Week 1 project for the SkillMe Cybersecurity Internship.
Evaluates password strength locally using mandatory rule checks
(length, lowercase, uppercase, digits, symbols) and an optional
common-password check, without displaying or saving the entered password.
"""

from __future__ import annotations

import getpass
from pathlib import Path

# ---------------------------------------------------------------------------
# Scoring Configuration (Mandatory Rules)
# ---------------------------------------------------------------------------
MAX_LENGTH_SCORE = 40
PARTIAL_LENGTH_SCORE = 20
CHARACTER_RULE_SCORE = 15
MAX_TOTAL_SCORE = (
    MAX_LENGTH_SCORE + 4 * CHARACTER_RULE_SCORE
)  # 40 + 60 = 100

STRONG_THRESHOLD = 90
MEDIUM_THRESHOLD = 61
COMMON_PASSWORD_SCORE_CAP = 40

# ---------------------------------------------------------------------------
# Optional Stretch Goal Configuration
# ---------------------------------------------------------------------------
DEFAULT_COMMON_PASSWORDS_PATH = (
    Path(__file__).resolve().parent / "common_passwords.txt"
)


# ===========================================================================
# Mandatory Core Rules
# ===========================================================================
def check_length(pw: str) -> int:
    """Score password length out of 40 points.

    - 12 or more characters: 40 points
    - 8 to 11 characters:    20 points
    - Under 8 characters:    0 points
    """
    length = len(pw)
    if length >= 12:
        return MAX_LENGTH_SCORE
    if length >= 8:
        return PARTIAL_LENGTH_SCORE
    return 0


def check_lowercase(pw: str) -> int:
    """Return 15 points if the password contains at least one lowercase letter."""
    return CHARACTER_RULE_SCORE if any(char.islower() for char in pw) else 0


def check_uppercase(pw: str) -> int:
    """Return 15 points if the password contains at least one uppercase letter."""
    return CHARACTER_RULE_SCORE if any(char.isupper() for char in pw) else 0


def check_digits(pw: str) -> int:
    """Return 15 points if the password contains at least one digit."""
    return CHARACTER_RULE_SCORE if any(char.isdigit() for char in pw) else 0


def check_symbols(pw: str) -> int:
    """Return 15 points if the password contains at least one special symbol."""
    has_symbol = any(
        not char.isalnum() and not char.isspace() for char in pw
    )
    return CHARACTER_RULE_SCORE if has_symbol else 0


def calculate_total_score(pw: str) -> int:
    """Combine all mandatory rule checks into a total score out of 100."""
    return (
        check_length(pw)
        + check_lowercase(pw)
        + check_uppercase(pw)
        + check_digits(pw)
        + check_symbols(pw)
    )


def classify_password(score: int, is_common: bool = False) -> str:
    """Classify a password as 'Weak', 'Medium', or 'Strong'.

    If the optional common-password check flags the password, it is
    immediately classified as 'Weak' regardless of character rules.
    """
    if is_common:
        return "Weak"
    if score >= STRONG_THRESHOLD:
        return "Strong"
    if score >= MEDIUM_THRESHOLD:
        return "Medium"
    return "Weak"


def get_improvement_tips(pw: str, is_common: bool = False) -> list[str]:
    """Return specific improvement tips for every missing rule."""
    tips: list[str] = []

    length_score = check_length(pw)
    if length_score == 0:
        tips.append(
            "Use at least 8 characters (12 or more characters is strongly recommended)."
        )
    elif length_score < MAX_LENGTH_SCORE:
        tips.append(
            "Increase length to at least 12 characters for full length points and Strong status."
        )

    if check_lowercase(pw) == 0:
        tips.append("Add at least one lowercase letter (a-z).")

    if check_uppercase(pw) == 0:
        tips.append("Add at least one uppercase letter (A-Z).")

    if check_digits(pw) == 0:
        tips.append("Add at least one numeric digit (0-9).")

    if check_symbols(pw) == 0:
        tips.append(
            "Add at least one special symbol (e.g., !, @, #, $, %, &)."
        )

    if is_common:
        tips.append(
            "Avoid commonly used passwords (matched common-password list); choose a unique passphrase."
        )

    return tips


# ===========================================================================
# Optional Stretch Goal: Common-Password List Check
# ===========================================================================
def load_common_passwords(
    filepath: Path | str = DEFAULT_COMMON_PASSWORDS_PATH,
) -> set[str]:
    """Load common passwords from a text file into a lowercase set.

    Returns an empty set if the file is unavailable so core checks still run.
    """
    path = Path(filepath)
    if not path.is_file():
        return set()

    with path.open("r", encoding="utf-8") as file:
        return {line.strip().lower() for line in file if line.strip()}


def is_common_password(pw: str, common_passwords: set[str]) -> bool:
    """Return True if the password matches any entry in common_passwords."""
    if not pw or not common_passwords:
        return False
    return pw.lower() in common_passwords


# ===========================================================================
# Evaluation & CLI Entry Point
# ===========================================================================
def evaluate_password(
    pw: str, common_passwords: set[str] | None = None
) -> tuple[int, str, list[str]]:
    """Evaluate a password and return (score, strength_label, improvement_tips)."""
    raw_score = calculate_total_score(pw)
    common_match = is_common_password(pw, common_passwords or set())
    final_score = (
        min(raw_score, COMMON_PASSWORD_SCORE_CAP) if common_match else raw_score
    )
    strength = classify_password(final_score, is_common=common_match)
    tips = get_improvement_tips(pw, is_common=common_match)
    return final_score, strength, tips


def main() -> None:
    """Prompt securely for a password and display score, strength, and tips."""
    common_passwords = load_common_passwords()

    try:
        password = getpass.getpass("Enter password to check (input hidden): ")
    except (KeyboardInterrupt, EOFError):
        print("\nInput cancelled. Exiting PassGuard.")
        return

    score, strength, tips = evaluate_password(password, common_passwords)

    # Clear local reference promptly; never display or save the entered password.
    del password

    print("\n--- PassGuard Result ---")
    print(f"Score: {score}/{MAX_TOTAL_SCORE}")
    print(f"Strength: {strength}")
    print("Improvement Tips:")
    if tips:
        for tip in tips:
            print(f"  - {tip}")
    else:
        print("  - None. Your password meets all checked strength rules.")


if __name__ == "__main__":
    main()
