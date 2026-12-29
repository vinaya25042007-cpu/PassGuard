"""Pytest suite for PassGuard (Week 1 rules, Week 2 entropy & patterns, stretch goal, privacy)."""

import getpass
import math
from pathlib import Path
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import passguard  # noqa: E402


# ---------------------------------------------------------------------------
# Week 1 Mandatory Rule & Score Consistency Tests
# ---------------------------------------------------------------------------
def test_check_length_scoring() -> None:
    assert passguard.check_length("") == 0
    assert passguard.check_length("abc123") == 0
    assert passguard.check_length("1234567") == 0
    assert passguard.check_length("abcdefgh") == 20
    assert passguard.check_length("abcdefghijk") == 20
    assert passguard.check_length("abcdefghijkl") == 40
    assert passguard.check_length("Cyber!Shield#94Mx") == 40


def test_character_class_checks() -> None:
    assert passguard.check_lowercase("ABC123!") == 0
    assert passguard.check_lowercase("ABc123!") == 15

    assert passguard.check_uppercase("abc123!") == 0
    assert passguard.check_uppercase("abC123!") == 15

    assert passguard.check_digits("Abcdef!") == 0
    assert passguard.check_digits("Abcdef1!") == 15

    assert passguard.check_symbols("Abcdef12") == 0
    assert passguard.check_symbols("Abcdef 12") == 0
    assert passguard.check_symbols("Abcdef12!") == 15


def test_week1_weak_example_abc123_keeps_same_score() -> None:
    common = passguard.load_common_passwords()
    score, strength, tips = passguard.evaluate_password("abc123", common)
    assert score == 30
    assert strength == "Weak"
    joined = " ".join(tips).lower()
    assert "8 characters" in joined
    assert "uppercase" in joined
    assert "symbol" in joined
    assert "common.txt" in joined


def test_week1_medium_example_without_patterns_keeps_same_score() -> None:
    common = passguard.load_common_passwords()
    score, strength, tips = passguard.evaluate_password("CyberPass89", common)
    assert score == 65
    assert strength == "Medium"
    assert len(tips) == 2


def test_week1_strong_example_without_patterns_keeps_same_score() -> None:
    common = passguard.load_common_passwords()
    score, strength, tips = passguard.evaluate_password("Cyber!Shield#94Mx", common)
    assert score == 100
    assert strength == "Strong"
    assert tips == []


def test_empty_password_reports_all_missing_rules() -> None:
    score, strength, tips = passguard.evaluate_password("", set())
    assert score == 0
    assert strength == "Weak"
    assert len(tips) == 5


# ---------------------------------------------------------------------------
# Week 2 Entropy & Common Password Checks
# ---------------------------------------------------------------------------
def test_entropy_calculation_matches_formula() -> None:
    # "abc123": length 6, lowercase(26) + digits(10) = pool 36
    expected_abc123 = round(6 * math.log2(36), 2)
    assert passguard.calculate_pool_size("abc123") == 36
    assert passguard.estimate_entropy("abc123") == expected_abc123
    assert passguard.estimate_entropy("") == 0.0

    # All 4 classes: 26 + 26 + 10 + 32 = 94
    pw = "Cyber!Shield#94Mx"
    assert passguard.calculate_pool_size(pw) == 94
    assert passguard.estimate_entropy(pw) == round(len(pw) * math.log2(94), 2)


def test_common_txt_loading_and_case_insensitive_match() -> None:
    common = passguard.load_common_passwords()
    assert "password" in common
    assert "abc123" in common
    assert "qwerty" in common

    result = passguard.analyze_password("QWERTY", common)
    assert result.strength == "Weak"
    assert result.score <= passguard.COMMON_PASSWORD_SCORE_CAP
    assert result.patterns["is_common"] is True


def test_missing_common_file_falls_back_gracefully() -> None:
    assert passguard.load_common_passwords(PROJECT_ROOT / "missing.txt") == set()


# ---------------------------------------------------------------------------
# Week 2 Pattern Detection & Score Penalty Tests
# ---------------------------------------------------------------------------
def test_password2024_flagged_for_common_word_and_year_pattern() -> None:
    common = passguard.load_common_passwords()
    result = passguard.analyze_password("Password2024!", common)
    flags = passguard.get_pattern_flags(result.patterns)
    joined_flags = " ".join(flags).lower()

    assert "password" in result.patterns["common_words"]
    assert "2024" in result.patterns["years"]
    assert "common word" in joined_flags
    assert "year" in joined_flags
    # Long mixed password (raw 100) is penalized below Strong
    assert result.raw_score == 100
    assert result.score < 90
    assert result.strength == "Weak"


def test_keyboard_sequence_qwerty_and_1234_lower_long_password_score() -> None:
    common = passguard.load_common_passwords()
    res_qwerty = passguard.analyze_password("MyStr0ng!qwerty", common)
    assert "qwerty" in res_qwerty.patterns["keyboard_sequences"]
    assert res_qwerty.raw_score == 100
    assert res_qwerty.score == 80
    assert res_qwerty.strength == "Medium"

    res_digits = passguard.analyze_password("Secure!Pass1234", common)
    assert "1234" in res_digits.patterns["keyboard_sequences"]
    assert res_digits.raw_score == 100
    assert res_digits.score == 80
    assert res_digits.strength == "Medium"


def test_repeated_characters_lower_score() -> None:
    result = passguard.analyze_password("X9#kL!aaa2mP", set())
    assert "aaa" in result.patterns["repeated_chars"]
    assert result.raw_score == 100
    assert result.score == 80
    assert result.strength == "Medium"


def test_year_2004_detection_lowers_long_password_score() -> None:
    result = passguard.analyze_password("Tr0ub4dour!2004", set())
    assert result.patterns["years"] == ["2004"]
    assert result.raw_score == 100
    assert result.score == 85
    assert result.strength == "Medium"


# ---------------------------------------------------------------------------
# Week 2 Optional Stretch Goal: Guess-Time Estimation
# ---------------------------------------------------------------------------
def test_guess_time_estimation_plain_english() -> None:
    common = passguard.load_common_passwords()
    weak_res = passguard.analyze_password("abc123", common, guesses_per_second=1_000_000_000)
    assert "instant" in weak_res.guess_time_text.lower()

    fast_sec, fast_text = passguard.estimate_crack_time(
        "Pass1234", guesses_per_second=1_000_000_000
    )
    slow_sec, slow_text = passguard.estimate_crack_time(
        "Pass1234", guesses_per_second=10
    )
    assert "day" in fast_text
    assert "years" in slow_text
    assert slow_sec > fast_sec

    strong_res = passguard.analyze_password(
        "Cyber!Shield#94Mx", common, guesses_per_second=1_000_000_000
    )
    assert "years" in strong_res.guess_time_text

    with pytest.raises(ValueError):
        passguard.estimate_crack_time("Abcd!1234", guesses_per_second=0)


# ---------------------------------------------------------------------------
# Privacy & CLI Output Tests
# ---------------------------------------------------------------------------
def test_cli_hides_password_and_prints_entropy_and_flags(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fictional_pw = "Password2024!"
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": fictional_pw)

    passguard.main([])
    output = capsys.readouterr().out

    assert fictional_pw not in output
    assert "Score: 60/100" in output
    assert "Strength: Weak" in output
    assert "Estimated Entropy:" in output
    assert "bits" in output
    assert "Estimated Guess Time" in output
    assert "Common word pattern detected" in output
    assert "Year pattern detected" in output


def test_cli_handles_keyboard_interrupt_gracefully(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def raise_interrupt(_prompt: str = "") -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr(getpass, "getpass", raise_interrupt)
    passguard.main([])
    output = capsys.readouterr().out
    assert "Input cancelled" in output
