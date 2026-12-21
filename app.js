// PassGuard Client-Side Evaluator (mirrors passguard.py exactly)
// Runs strictly in the browser; entered passwords are never logged, stored, or sent.

const MAX_LENGTH_SCORE = 40;
const PARTIAL_LENGTH_SCORE = 20;
const CHARACTER_RULE_SCORE = 15;
const STRONG_THRESHOLD = 90;
const MEDIUM_THRESHOLD = 61;
const COMMON_PASSWORD_SCORE_CAP = 40;

// Exact optional stretch-goal dictionary from common_passwords.txt
const COMMON_PASSWORDS = new Set([
  "123456",
  "password",
  "12345678",
  "qwerty",
  "123456789",
  "12345",
  "1234",
  "111111",
  "1234567",
  "dragon",
  "123123",
  "baseball",
  "abc123",
  "football",
  "monkey",
  "letmein",
  "shadow",
  "master",
  "666666",
  "qwertyuiop",
  "123321",
  "mustang",
  "1234567890",
  "michael",
  "superman",
  "welcome",
  "admin",
  "pass123",
  "password1",
  "password123",
]);

function checkLength(pw) {
  if (pw.length >= 12) return MAX_LENGTH_SCORE;
  if (pw.length >= 8) return PARTIAL_LENGTH_SCORE;
  return 0;
}

function checkLowercase(pw) {
  return /\p{Ll}/u.test(pw) ? CHARACTER_RULE_SCORE : 0;
}

function checkUppercase(pw) {
  return /\p{Lu}/u.test(pw) ? CHARACTER_RULE_SCORE : 0;
}

function checkDigits(pw) {
  return /\p{Nd}/u.test(pw) ? CHARACTER_RULE_SCORE : 0;
}

function checkSymbols(pw) {
  for (const ch of pw) {
    if (!/[\p{L}\p{N}\s]/u.test(ch)) {
      return CHARACTER_RULE_SCORE;
    }
  }
  return 0;
}

function isCommonPassword(pw) {
  if (!pw) return false;
  return COMMON_PASSWORDS.has(pw.toLowerCase());
}

function classifyPassword(score, isCommon) {
  if (isCommon) return "Weak";
  if (score >= STRONG_THRESHOLD) return "Strong";
  if (score >= MEDIUM_THRESHOLD) return "Medium";
  return "Weak";
}

function getImprovementTips(scores, isCommon) {
  const tips = [];

  if (scores.length === 0) {
    tips.push(
      "Use at least 8 characters (12 or more characters is strongly recommended)."
    );
  } else if (scores.length < MAX_LENGTH_SCORE) {
    tips.push(
      "Increase length to at least 12 characters for full length points and Strong status."
    );
  }

  if (scores.lowercase === 0) {
    tips.push("Add at least one lowercase letter (a-z).");
  }
  if (scores.uppercase === 0) {
    tips.push("Add at least one uppercase letter (A-Z).");
  }
  if (scores.digits === 0) {
    tips.push("Add at least one numeric digit (0-9).");
  }
  if (scores.symbols === 0) {
    tips.push("Add at least one special symbol (e.g., !, @, #, $, %, &).");
  }
  if (isCommon) {
    tips.push(
      "Avoid commonly used passwords (matched common-password list); choose a unique passphrase."
    );
  }

  return tips;
}

function evaluatePassword(pw) {
  const scores = {
    length: checkLength(pw),
    lowercase: checkLowercase(pw),
    uppercase: checkUppercase(pw),
    digits: checkDigits(pw),
    symbols: checkSymbols(pw),
  };

  const rawScore =
    scores.length +
    scores.lowercase +
    scores.uppercase +
    scores.digits +
    scores.symbols;

  const isCommon = isCommonPassword(pw);
  const finalScore = isCommon
    ? Math.min(rawScore, COMMON_PASSWORD_SCORE_CAP)
    : rawScore;
  const strength = classifyPassword(finalScore, isCommon);
  const tips = getImprovementTips(scores, isCommon);

  return { finalScore, strength, scores, isCommon, tips };
}

function setRuleState(selector, text, passed) {
  const card = document.querySelector(`[data-rule="${selector}"]`);
  card.classList.remove("passed", "failed");
  card.classList.add(passed ? "passed" : "failed");
  card.querySelector(".rule-pts").textContent = text;
}

function renderResult(result) {
  const scoreValue = document.getElementById("score-value");
  const strengthBadge = document.getElementById("strength-badge");
  const meterTrack = document.getElementById("meter-track");
  const meterFill = document.getElementById("meter-fill");
  const tipsList = document.getElementById("tips-list");

  scoreValue.textContent = `${result.finalScore} / 100`;

  const level = result.strength.toLowerCase();
  strengthBadge.textContent = result.strength;
  strengthBadge.className = `strength-badge ${level}`;

  meterTrack.setAttribute("aria-valuenow", String(result.finalScore));
  meterFill.style.width = `${result.finalScore}%`;
  meterFill.style.backgroundColor =
    level === "strong"
      ? "var(--strong)"
      : level === "medium"
        ? "var(--medium)"
        : "var(--weak)";

  setRuleState(
    "length",
    `${result.scores.length} / 40`,
    result.scores.length === MAX_LENGTH_SCORE
  );
  setRuleState(
    "lowercase",
    `${result.scores.lowercase} / 15`,
    result.scores.lowercase > 0
  );
  setRuleState(
    "uppercase",
    `${result.scores.uppercase} / 15`,
    result.scores.uppercase > 0
  );
  setRuleState(
    "digits",
    `${result.scores.digits} / 15`,
    result.scores.digits > 0
  );
  setRuleState(
    "symbols",
    `${result.scores.symbols} / 15`,
    result.scores.symbols > 0
  );
  setRuleState(
    "common",
    result.isCommon ? "Matched (Weak)" : "Not matched",
    !result.isCommon
  );

  tipsList.innerHTML = "";
  if (result.tips.length === 0) {
    const li = document.createElement("li");
    li.className = "tip-strong";
    li.textContent = "None. Your password meets all checked strength rules.";
    tipsList.appendChild(li);
  } else {
    for (const tip of result.tips) {
      const li = document.createElement("li");
      li.textContent = tip;
      tipsList.appendChild(li);
    }
  }
}

const form = document.getElementById("passguard-form");
const input = document.getElementById("password-input");

form.addEventListener("submit", (event) => {
  event.preventDefault();
  renderResult(evaluatePassword(input.value));
});

input.addEventListener("input", () => {
  renderResult(evaluatePassword(input.value));
});

for (const btn of document.querySelectorAll(".sample-btn")) {
  btn.addEventListener("click", () => {
    input.value = btn.dataset.sample || "";
    renderResult(evaluatePassword(input.value));
  });
}
