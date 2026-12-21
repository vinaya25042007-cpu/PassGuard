"""Unit tests for PassGuard (mandatory rules, optional stretch goal, and privacy)."""

from io import StringIO
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import passguard  # noqa: E402


class TestMandatoryRuleChecks(unittest.TestCase):
    """Verify individual rule scoring functions."""

    def test_check_length(self) -> None:
        self.assertEqual(passguard.check_length(""), 0)
        self.assertEqual(passguard.check_length("abc123"), 0)
        self.assertEqual(passguard.check_length("1234567"), 0)
        self.assertEqual(passguard.check_length("abcdefgh"), 20)
        self.assertEqual(passguard.check_length("abcdefghijk"), 20)
        self.assertEqual(passguard.check_length("abcdefghijkl"), 40)
        self.assertEqual(passguard.check_length("CyberGuard#2026"), 40)

    def test_check_lowercase(self) -> None:
        self.assertEqual(passguard.check_lowercase("ABC123!"), 0)
        self.assertEqual(passguard.check_lowercase("ABc123!"), 15)

    def test_check_uppercase(self) -> None:
        self.assertEqual(passguard.check_uppercase("abc123!"), 0)
        self.assertEqual(passguard.check_uppercase("abC123!"), 15)

    def test_check_digits(self) -> None:
        self.assertEqual(passguard.check_digits("Abcdef!"), 0)
        self.assertEqual(passguard.check_digits("Abcdef1!"), 15)

    def test_check_symbols(self) -> None:
        self.assertEqual(passguard.check_symbols("Abcdef12"), 0)
        self.assertEqual(passguard.check_symbols("Abcdef 12"), 0)
        self.assertEqual(passguard.check_symbols("Abcdef12!"), 15)


class TestClassificationAndTips(unittest.TestCase):
    """Verify total score, Weak/Medium/Strong labels, and improvement tips."""

    def test_abc123_is_weak_without_common_list(self) -> None:
        score, strength, tips = passguard.evaluate_password("abc123", set())
        self.assertEqual(score, 30)
        self.assertEqual(strength, "Weak")
        joined = " ".join(tips).lower()
        self.assertIn("8 characters", joined)
        self.assertIn("uppercase", joined)
        self.assertIn("symbol", joined)
        self.assertNotIn("lowercase", joined)
        self.assertNotIn("digit", joined)

    def test_short_all_classes_still_weak(self) -> None:
        score, strength, _ = passguard.evaluate_password("Ab1!", set())
        self.assertEqual(score, 60)
        self.assertEqual(strength, "Weak")

    def test_medium_passwords(self) -> None:
        score1, strength1, tips1 = passguard.evaluate_password("Pass1234", set())
        self.assertEqual(score1, 65)
        self.assertEqual(strength1, "Medium")
        self.assertEqual(len(tips1), 2)

        score2, strength2, tips2 = passguard.evaluate_password(
            "CyberPass2026", set()
        )
        self.assertEqual(score2, 85)
        self.assertEqual(strength2, "Medium")
        self.assertEqual(len(tips2), 1)
        self.assertIn("symbol", tips2[0].lower())

    def test_long_mixed_password_is_strong(self) -> None:
        score, strength, tips = passguard.evaluate_password(
            "CyberGuard#2026", set()
        )
        self.assertEqual(score, 100)
        self.assertEqual(strength, "Strong")
        self.assertEqual(tips, [])

    def test_empty_password_reports_all_five_missing_rules(self) -> None:
        score, strength, tips = passguard.evaluate_password("", set())
        self.assertEqual(score, 0)
        self.assertEqual(strength, "Weak")
        self.assertEqual(len(tips), 5)


class TestOptionalCommonPasswordStretchGoal(unittest.TestCase):
    """Verify optional common-password list handling."""

    def test_load_default_common_passwords(self) -> None:
        common = passguard.load_common_passwords()
        self.assertIn("abc123", common)
        self.assertIn("password", common)

    def test_missing_file_returns_empty_set(self) -> None:
        common = passguard.load_common_passwords(
            PROJECT_ROOT / "does_not_exist.txt"
        )
        self.assertEqual(common, set())

    def test_common_password_immediately_classified_weak(self) -> None:
        common = {"welcome@2024"}
        score, strength, tips = passguard.evaluate_password(
            "Welcome@2024", common
        )
        self.assertLessEqual(score, passguard.COMMON_PASSWORD_SCORE_CAP)
        self.assertEqual(strength, "Weak")
        self.assertTrue(
            any("common" in tip.lower() for tip in tips),
            "Expected a common-password warning tip.",
        )


class TestCliSecurityAndPrivacy(unittest.TestCase):
    """Verify getpass usage and that entered passwords are never displayed."""

    def test_main_hides_password_and_prints_only_result(self) -> None:
        fictional_pw = "Fictional!Sample#2026"
        stdout_buffer = StringIO()
        with (
            patch("getpass.getpass", return_value=fictional_pw) as mock_getpass,
            patch("sys.stdout", stdout_buffer),
        ):
            passguard.main()

        mock_getpass.assert_called_once()
        output = stdout_buffer.getvalue()
        self.assertNotIn(fictional_pw, output)
        self.assertIn("Score: 100/100", output)
        self.assertIn("Strength: Strong", output)
        self.assertIn("Improvement Tips:", output)

    def test_main_handles_keyboard_interrupt_gracefully(self) -> None:
        stdout_buffer = StringIO()
        with (
            patch("getpass.getpass", side_effect=KeyboardInterrupt),
            patch("sys.stdout", stdout_buffer),
        ):
            passguard.main()

        self.assertIn("Input cancelled", stdout_buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
