"""PassGuard: Educational CLI password strength and pattern checker.

SkillMe Cybersecurity Internship — Week 1 & Week 2.
Evaluates password strength locally using:
- Week 1 mandatory rules: length, lowercase, uppercase, digits, symbols.
- Week 2 checks: Shannon-style pool entropy (length * log2(pool_size)),
  common passwords/words in common.txt, keyboard/character sequences,
  repeated characters, and 4-digit years, lowering scores on pattern matches.
- Optional Week 2 stretch goal: plain-English crack-time estimate at a
  configurable guesses-per-second rate.

Never displays or saves the entered password.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import getpass
import math
from pathlib import Path
import re
from typing import Any

# ---------------------------------------------------------------------------
# Scoring Configuration (Week 1 Base Rules + Week 2 Pattern Penalties)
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

COMMON_WORD_PENALTY = 25
SEQUENCE_PENALTY = 20
REPEAT_PENALTY = 20
YEAR_PENALTY = 15

DEFAULT_GUESSES_PER_SECOND = 1_000_000_000  # 1 billion guesses/sec
SECONDS_PER_YEAR = 365.25 * 86_400

DEFAULT_COMMON_PASSWORDS_PATH = Path(__file__).resolve().parent / "common.txt"

KEYBOARD_SEQUENCES = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "01234567890",
    "abcdefghijklmnopqrstuvwxyz",
    "1qaz",
    "2wsx",
    "3edc",
    "4rfv",
    "5tgb",
    "6yhn",
    "7ujm",
)

YEAR_PATTERN = re.compile(r"(?<!\d)(?:19\d{2}|20\d{2})(?!\d)")
REPEAT_PATTERN = re.compile(r"(.)\1{2,}")


@dataclass(frozen=True)
class EvaluationResult:
    """Structured password evaluation summary without storing raw input."""

    score: int
    raw_score: int
    strength: str
    entropy_bits: float
    pool_size: int
    patterns: dict[str, Any]
    tips: list[str]
    guess_seconds: float
    guess_time_text: str
    guesses_per_second: float


# ===========================================================================
# Week 1 Mandatory Core Rules (Preserved)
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
    """Combine all mandatory character-rule checks into a base score (0-100)."""
    return (
        check_length(pw)
        + check_lowercase(pw)
        + check_uppercase(pw)
        + check_digits(pw)
        + check_symbols(pw)
    )


def classify_password(score: int, is_common: bool = False) -> str:
    """Classify a password as 'Weak', 'Medium', or 'Strong'."""
    if is_common:
        return "Weak"
    if score >= STRONG_THRESHOLD:
        return "Strong"
    if score >= MEDIUM_THRESHOLD:
        return "Medium"
    return "Weak"


# ===========================================================================
# Week 2: Entropy Estimation
# ===========================================================================
def calculate_pool_size(pw: str) -> int:
    """Estimate character pool size from active character classes."""
    pool_size = 0
    if any(char.islower() for char in pw):
        pool_size += 26
    if any(char.isupper() for char in pw):
        pool_size += 26
    if any(char.isdigit() for char in pw):
        pool_size += 10
    if any(not char.isalnum() and not char.isspace() for char in pw):
        pool_size += 32
    if any(char.isspace() for char in pw):
        pool_size += 1
    return pool_size


def estimate_entropy(pw: str) -> float:
    """Estimate password entropy in bits using length * log2(pool_size)."""
    if not pw:
        return 0.0
    pool_size = calculate_pool_size(pw)
    if pool_size <= 0:
        return 0.0
    return round(len(pw) * math.log2(pool_size), 2)


# ===========================================================================
# Week 2: Common Passwords (common.txt) & Pattern Detection
# ===========================================================================
def load_common_passwords(
    filepath: Path | str = DEFAULT_COMMON_PASSWORDS_PATH,
) -> set[str]:
    """Load common passwords and words from common.txt as a lowercase set."""
    path = Path(filepath)
    if not path.is_file():
        return set()

    with path.open("r", encoding="utf-8") as file:
        return {
            line.strip().lower()
            for line in file
            if line.strip() and not line.lstrip().startswith("#")
        }


def is_common_password(pw: str, common_passwords: set[str]) -> bool:
    """Return True if the password matches an entry in common.txt (case-insensitive)."""
    if not pw or not common_passwords:
        return False
    return pw.lower() in common_passwords


def _is_keyboard_row_word(word: str) -> bool:
    """Return True if word is strictly part of a known keyboard row."""
    return any(
        word in seq or word in seq[::-1]
        for seq in ("qwertyuiop", "asdfghjkl", "zxcvbnm")
    )


def find_common_words(pw: str, common_passwords: set[str]) -> list[str]:
    """Find embedded alphabetic common words (len >= 4) inside lowercase password."""
    if not pw or not common_passwords:
        return []

    lower_pw = pw.lower()
    candidates = sorted(
        (
            word
            for word in common_passwords
            if len(word) >= 4
            and word.isalpha()
            and not _is_keyboard_row_word(word)
        ),
        key=len,
        reverse=True,
    )

    matches: list[str] = []
    for word in candidates:
        if word in lower_pw and not any(word in existing for existing in matches):
            matches.append(word)
    return matches


def detect_keyboard_sequences(pw: str, min_length: int = 4) -> list[str]:
    """Detect contiguous forward or reverse keyboard/alphanumeric sequences."""
    if len(pw) < min_length:
        return []

    lower_pw = pw.lower()
    all_tracks = KEYBOARD_SEQUENCES + tuple(seq[::-1] for seq in KEYBOARD_SEQUENCES)
    matches: list[str] = []
    idx = 0

    while idx <= len(lower_pw) - min_length:
        longest_match = ""
        for end in range(len(lower_pw), idx + min_length - 1, -1):
            segment = lower_pw[idx:end]
            if any(segment in track for track in all_tracks):
                longest_match = segment
                break
        if longest_match:
            if longest_match not in matches:
                matches.append(longest_match)
            idx += len(longest_match)
        else:
            idx += 1

    return matches


def detect_repeated_characters(pw: str, min_repeat: int = 3) -> list[str]:
    """Detect runs of repeated identical characters (e.g. 'aaa', '1111')."""
    if len(pw) < min_repeat:
        return []
    pattern = (
        REPEAT_PATTERN
        if min_repeat == 3
        else re.compile(rf"(.)\1{{{min_repeat - 1},}}")
    )
    return [match.group(0) for match in pattern.finditer(pw)]


def detect_years(pw: str) -> list[str]:
    """Detect 4-digit calendar years (1900-2099) such as 2004 or 2024."""
    if len(pw) < 4:
        return []
    return YEAR_PATTERN.findall(pw)


def analyze_patterns(
    pw: str, common_passwords: set[str] | None = None
) -> dict[str, Any]:
    """Run all Week 2 common-word and pattern detectors on the password."""
    dictionary = common_passwords or set()
    exact_common = is_common_password(pw, dictionary)
    embedded_words = (
        [] if exact_common else find_common_words(pw, dictionary)
    )
    return {
        "is_common": exact_common,
        "common_words": embedded_words,
        "keyboard_sequences": detect_keyboard_sequences(pw),
        "repeated_chars": detect_repeated_characters(pw),
        "years": detect_years(pw),
    }


def calculate_pattern_penalty(patterns: dict[str, Any]) -> int:
    """Calculate total score deduction triggered by detected patterns."""
    penalty = 0
    if patterns.get("common_words"):
        penalty += COMMON_WORD_PENALTY
    if patterns.get("keyboard_sequences"):
        penalty += SEQUENCE_PENALTY
    if patterns.get("repeated_chars"):
        penalty += REPEAT_PENALTY
    if patterns.get("years"):
        penalty += YEAR_PENALTY
    return penalty


def get_pattern_flags(patterns: dict[str, Any]) -> list[str]:
    """Return human-readable pattern warnings without echoing the password."""
    flags: list[str] = []
    if patterns.get("is_common"):
        flags.append("Exact match on common password list (common.txt)")
    if patterns.get("common_words"):
        flags.append("Common word pattern detected (from common.txt)")
    if patterns.get("keyboard_sequences"):
        flags.append("Keyboard or character sequence pattern detected")
    if patterns.get("repeated_chars"):
        flags.append("Repeated character run detected")
    if patterns.get("years"):
        flags.append("Year pattern detected (4-digit calendar year)")
    return flags


def get_improvement_tips(
    pw: str,
    is_common: bool = False,
    patterns: dict[str, Any] | None = None,
) -> list[str]:
    """Return specific improvement tips for every missing rule and pattern."""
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

    active_patterns = patterns or {}
    if is_common or active_patterns.get("is_common"):
        tips.append(
            "Avoid commonly used passwords (matched common.txt); choose a unique passphrase."
        )
    if active_patterns.get("common_words"):
        tips.append(
            "Replace common dictionary words with unrelated random words."
        )
    if active_patterns.get("keyboard_sequences"):
        tips.append(
            "Remove predictable keyboard or number sequences (such as qwerty or 1234)."
        )
    if active_patterns.get("repeated_chars"):
        tips.append(
            "Avoid repeating the same character multiple times in a row."
        )
    if active_patterns.get("years"):
        tips.append(
            "Avoid using recognizable years (such as 2004 or 2024) in your password."
        )

    return tips


# ===========================================================================
# Week 2 Optional Stretch Goal: Plain-English Guess Time Estimation
# ===========================================================================
def format_duration(seconds: float) -> str:
    """Format a duration in seconds into readable plain English."""
    if seconds < 1:
        return "less than 1 second (instant)"
    if seconds < 60:
        return f"about {seconds:.1f} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"about {minutes:.1f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"about {hours:.1f} hours"
    days = hours / 24
    if days < 365.25:
        return f"about {days:.1f} days"

    years = seconds / SECONDS_PER_YEAR
    if years < 1_000:
        return f"about {years:.1f} years"
    if years < 1_000_000:
        return f"about {years:,.0f} years"
    if years < 1_000_000_000:
        return f"about {years / 1_000_000:.1f} million years"
    if years < 1_000_000_000_000:
        return f"about {years / 1_000_000_000:.1f} billion years"
    if years < 1_000_000_000_000_000:
        return f"about {years / 1_000_000_000_000:.1f} trillion years"
    return "over 1 quadrillion years"


def estimate_crack_time(
    pw: str,
    guesses_per_second: float = DEFAULT_GUESSES_PER_SECOND,
    is_common: bool = False,
) -> tuple[float, str]:
    """Estimate average time to guess a password at a given guess rate."""
    if guesses_per_second <= 0:
        raise ValueError("guesses_per_second must be greater than zero.")
    if not pw:
        return 0.0, "instant (empty password)"
    if is_common:
        return 0.0, "instant (matched common.txt list)"

    entropy_bits = estimate_entropy(pw)
    # Use log2 arithmetic to prevent float overflow on high-entropy inputs.
    log2_avg_guesses = max(entropy_bits - 1.0, 0.0)
    log2_seconds = log2_avg_guesses - math.log2(guesses_per_second)

    if log2_seconds >= 90:
        return float("inf"), "over 1 quadrillion years"

    seconds = 2.0**log2_seconds
    return seconds, format_duration(seconds)


# ===========================================================================
# Evaluation & CLI Entry Point
# ===========================================================================
def analyze_password(
    pw: str,
    common_passwords: set[str] | None = None,
    guesses_per_second: float = DEFAULT_GUESSES_PER_SECOND,
) -> EvaluationResult:
    """Evaluate a password completely without exposing raw password text."""
    raw_score = calculate_total_score(pw)
    patterns = analyze_patterns(pw, common_passwords)
    is_common = bool(patterns["is_common"])

    penalty = 0 if is_common else calculate_pattern_penalty(patterns)
    score = max(0, raw_score - penalty)
    if is_common:
        score = min(score, COMMON_PASSWORD_SCORE_CAP)

    strength = classify_password(score, is_common=is_common)
    pool_size = calculate_pool_size(pw)
    entropy_bits = estimate_entropy(pw)
    tips = get_improvement_tips(pw, is_common=is_common, patterns=patterns)
    guess_seconds, guess_time_text = estimate_crack_time(
        pw,
        guesses_per_second=guesses_per_second,
        is_common=is_common,
    )
    if not is_common and penalty > 0 and pw:
        guess_time_text = (
            f"{guess_time_text} (brute-force estimate; much faster due to patterns)"
        )

    return EvaluationResult(
        score=score,
        raw_score=raw_score,
        strength=strength,
        entropy_bits=entropy_bits,
        pool_size=pool_size,
        patterns=patterns,
        tips=tips,
        guess_seconds=guess_seconds,
        guess_time_text=guess_time_text,
        guesses_per_second=guesses_per_second,
    )


def evaluate_password(
    pw: str, common_passwords: set[str] | None = None
) -> tuple[int, str, list[str]]:
    """Evaluate a password and return (score, strength_label, improvement_tips)."""
    result = analyze_password(pw, common_passwords)
    return result.score, result.strength, result.tips


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="PassGuard: Local educational password strength & pattern checker."
    )
    parser.add_argument(
        "-g",
        "--guesses-per-second",
        type=float,
        default=DEFAULT_GUESSES_PER_SECOND,
        help=(
            "Optional guess rate for plain-English crack-time estimation "
            f"(default: {DEFAULT_GUESSES_PER_SECOND:,})."
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Prompt securely for a password and display score, strength, entropy, and tips."""
    args = _parse_args(argv)
    if args.guesses_per_second <= 0:
        print("Error: --guesses-per-second must be greater than 0.")
        return

    common_passwords = load_common_passwords()

    try:
        password = getpass.getpass("Enter password to check (input hidden): ")
    except (KeyboardInterrupt, EOFError):
        print("\nInput cancelled. Exiting PassGuard.")
        return

    result = analyze_password(
        password,
        common_passwords=common_passwords,
        guesses_per_second=args.guesses_per_second,
    )

    # Clear local reference promptly; never display or save the entered password.
    del password

    pattern_flags = get_pattern_flags(result.patterns)

    print("\n--- PassGuard Result ---")
    print(f"Score: {result.score}/{MAX_TOTAL_SCORE}")
    print(f"Strength: {result.strength}")
    print(f"Estimated Entropy: {result.entropy_bits:.2f} bits")
    print(
        f"Estimated Guess Time (at {result.guesses_per_second:,.0f} guesses/sec): "
        f"{result.guess_time_text}"
    )

    if pattern_flags:
        print("Pattern Flags:")
        for flag in pattern_flags:
            print(f"  - {flag}")

    print("Improvement Tips:")
    if result.tips:
        for tip in result.tips:
            print(f"  - {tip}")
    else:
        print("  - None. Your password meets all checked rules and pattern checks.")


if __name__ == "__main__":
    main()
