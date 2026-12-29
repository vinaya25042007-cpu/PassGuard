// PassGuard Client-Side Evaluator — Week 1 & Week 2 (mirrors passguard.py)
// Runs strictly in the browser; entered passwords are never logged, stored, or sent.

const MAX_LENGTH_SCORE = 40;
const PARTIAL_LENGTH_SCORE = 20;
const CHARACTER_RULE_SCORE = 15;
const STRONG_THRESHOLD = 90;
const MEDIUM_THRESHOLD = 61;
const COMMON_PASSWORD_SCORE_CAP = 40;

const COMMON_WORD_PENALTY = 25;
const SEQUENCE_PENALTY = 20;
const REPEAT_PENALTY = 20;
const YEAR_PENALTY = 15;
const SECONDS_PER_YEAR = 365.25 * 86400;

// Exact list synced with common.txt
const COMMON_PASSWORDS = [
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
  "iloveyou",
  "sunshine",
  "princess",
  "trustno1",
  "passw0rd",
  "qwerty123",
  "secret",
  "computer",
  "freedom",
  "whatever",
  "pepper",
  "ginger",
  "summer",
  "winter",
  "jordan",
  "harley",
  "charlie",
  "starwars",
  "soccer",
  "qwertyui",
];
const COMMON_SET = new Set(COMMON_PASSWORDS);

const KEYBOARD_SEQUENCES = [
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
];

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

function calculatePoolSize(pw) {
  let pool = 0;
  if (/\p{Ll}/u.test(pw)) pool += 26;
  if (/\p{Lu}/u.test(pw)) pool += 26;
  if (/\p{Nd}/u.test(pw)) pool += 10;
  if (checkSymbols(pw) > 0) pool += 32;
  if (/\s/u.test(pw)) pool += 1;
  return pool;
}

function estimateEntropy(pw) {
  if (!pw) return 0;
  const pool = calculatePoolSize(pw);
  if (pool <= 0) return 0;
  return Math.round(pw.length * Math.log2(pool) * 100) / 100;
}

function isKeyboardRowWord(word) {
  return ["qwertyuiop", "asdfghjkl", "zxcvbnm"].some((seq) => {
    const rev = seq.split("").reverse().join("");
    return seq.includes(word) || rev.includes(word);
  });
}

function findCommonWords(pw) {
  if (!pw) return [];
  const lower = pw.toLowerCase();
  const candidates = COMMON_PASSWORDS.filter(
    (w) => w.length >= 4 && /^[a-z]+$/.test(w) && !isKeyboardRowWord(w)
  ).sort((a, b) => b.length - a.length);

  const matches = [];
  for (const word of candidates) {
    if (lower.includes(word) && !matches.some((existing) => existing.includes(word))) {
      matches.push(word);
    }
  }
  return matches;
}

function detectKeyboardSequences(pw, minLength = 4) {
  if (pw.length < minLength) return [];
  const lower = pw.toLowerCase();
  const tracks = [
    ...KEYBOARD_SEQUENCES,
    ...KEYBOARD_SEQUENCES.map((s) => s.split("").reverse().join("")),
  ];

  const matches = [];
  let idx = 0;
  while (idx <= lower.length - minLength) {
    let longest = "";
    for (let end = lower.length; end >= idx + minLength; end--) {
      const seg = lower.slice(idx, end);
      if (tracks.some((track) => track.includes(seg))) {
        longest = seg;
        break;
      }
    }
    if (longest) {
      if (!matches.includes(longest)) matches.push(longest);
      idx += longest.length;
    } else {
      idx += 1;
    }
  }
  return matches;
}

function detectRepeatedChars(pw) {
  if (pw.length < 3) return [];
  return pw.match(/(.)\1{2,}/g) || [];
}

function detectYears(pw) {
  if (pw.length < 4) return [];
  return pw.match(/(?<!\d)(?:19\d{2}|20\d{2})(?!\d)/g) || [];
}

function formatDuration(seconds) {
  if (seconds < 1) return "less than 1 second (instant)";
  if (seconds < 60) return `about ${seconds.toFixed(1)} seconds`;
  const minutes = seconds / 60;
  if (minutes < 60) return `about ${minutes.toFixed(1)} minutes`;
  const hours = minutes / 60;
  if (hours < 24) return `about ${hours.toFixed(1)} hours`;
  const days = hours / 24;
  if (days < 365.25) return `about ${days.toFixed(1)} days`;

  const years = seconds / SECONDS_PER_YEAR;
  if (years < 1000) return `about ${years.toFixed(1)} years`;
  if (years < 1e6) return `about ${Math.round(years).toLocaleString()} years`;
  if (years < 1e9) return `about ${(years / 1e6).toFixed(1)} million years`;
  if (years < 1e12) return `about ${(years / 1e9).toFixed(1)} billion years`;
  if (years < 1e15) return `about ${(years / 1e12).toFixed(1)} trillion years`;
  return "over 1 quadrillion years";
}

function estimateCrackTime(pw, guessesPerSecond, isCommon, hasPenalty) {
  if (!pw) return "instant (empty password)";
  if (isCommon) return "instant (matched common.txt list)";

  const entropyBits = estimateEntropy(pw);
  const log2AvgGuesses = Math.max(entropyBits - 1, 0);
  const log2Seconds = log2AvgGuesses - Math.log2(guessesPerSecond);
  let text =
    log2Seconds >= 90
      ? "over 1 quadrillion years"
      : formatDuration(Math.pow(2, log2Seconds));

  if (hasPenalty) {
    text += " (brute-force estimate; much faster due to patterns)";
  }
  return text;
}

function classifyPassword(score, isCommon) {
  if (isCommon) return "Weak";
  if (score >= STRONG_THRESHOLD) return "Strong";
  if (score >= MEDIUM_THRESHOLD) return "Medium";
  return "Weak";
}

function evaluatePassword(pw, guessesPerSecond) {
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

  const isCommon = Boolean(pw) && COMMON_SET.has(pw.toLowerCase());
  const commonWords = isCommon ? [] : findCommonWords(pw);
  const sequences = detectKeyboardSequences(pw);
  const repeats = detectRepeatedChars(pw);
  const years = detectYears(pw);

  let penalty = 0;
  if (!isCommon) {
    if (commonWords.length > 0) penalty += COMMON_WORD_PENALTY;
    if (sequences.length > 0) penalty += SEQUENCE_PENALTY;
    if (repeats.length > 0) penalty += REPEAT_PENALTY;
    if (years.length > 0) penalty += YEAR_PENALTY;
  }

  let finalScore = Math.max(0, rawScore - penalty);
  if (isCommon) {
    finalScore = Math.min(finalScore, COMMON_PASSWORD_SCORE_CAP);
  }

  const strength = classifyPassword(finalScore, isCommon);
  const entropyBits = estimateEntropy(pw);
  const guessTimeText = estimateCrackTime(
    pw,
    guessesPerSecond,
    isCommon,
    penalty > 0
  );

  const flags = [];
  if (isCommon) flags.push("Exact match on common password list (common.txt)");
  if (commonWords.length > 0) flags.push("Common word pattern detected (from common.txt)");
  if (sequences.length > 0) flags.push("Keyboard or character sequence pattern detected");
  if (repeats.length > 0) flags.push("Repeated character run detected");
  if (years.length > 0) flags.push("Year pattern detected (4-digit calendar year)");

  const tips = [];
  if (scores.length === 0) {
    tips.push("Use at least 8 characters (12 or more characters is strongly recommended).");
  } else if (scores.length < MAX_LENGTH_SCORE) {
    tips.push("Increase length to at least 12 characters for full length points and Strong status.");
  }
  if (scores.lowercase === 0) tips.push("Add at least one lowercase letter (a-z).");
  if (scores.uppercase === 0) tips.push("Add at least one uppercase letter (A-Z).");
  if (scores.digits === 0) tips.push("Add at least one numeric digit (0-9).");
  if (scores.symbols === 0) tips.push("Add at least one special symbol (e.g., !, @, #, $, %, &).");

  if (isCommon) {
    tips.push("Avoid commonly used passwords (matched common.txt); choose a unique passphrase.");
  }
  if (commonWords.length > 0) {
    tips.push("Replace common dictionary words with unrelated random words.");
  }
  if (sequences.length > 0) {
    tips.push("Remove predictable keyboard or number sequences (such as qwerty or 1234).");
  }
  if (repeats.length > 0) {
    tips.push("Avoid repeating the same character multiple times in a row.");
  }
  if (years.length > 0) {
    tips.push("Avoid using recognizable years (such as 2004 or 2024) in your password.");
  }

  return {
    finalScore,
    strength,
    entropyBits,
    guessTimeText,
    scores,
    isCommon,
    commonWords,
    sequences,
    repeats,
    years,
    flags,
    tips,
  };
}

function setRuleState(selector, text, passed) {
  const card = document.querySelector(`[data-rule="${selector}"]`);
  card.classList.remove("passed", "failed");
  card.classList.add(passed ? "passed" : "failed");
  card.querySelector(".rule-pts").textContent = text;
}

function renderResult(result) {
  const scoreValue = document.getElementById("score-value");
  const entropyValue = document.getElementById("entropy-value");
  const strengthBadge = document.getElementById("strength-badge");
  const meterTrack = document.getElementById("meter-track");
  const meterFill = document.getElementById("meter-fill");
  const guessTimeValue = document.getElementById("guess-time-value");
  const tipsList = document.getElementById("tips-list");

  scoreValue.textContent = `${result.finalScore} / 100`;
  entropyValue.textContent = `${result.entropyBits.toFixed(2)} bits`;
  guessTimeValue.textContent = result.guessTimeText;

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
  setRuleState("lowercase", `${result.scores.lowercase} / 15`, result.scores.lowercase > 0);
  setRuleState("uppercase", `${result.scores.uppercase} / 15`, result.scores.uppercase > 0);
  setRuleState("digits", `${result.scores.digits} / 15`, result.scores.digits > 0);
  setRuleState("symbols", `${result.scores.symbols} / 15`, result.scores.symbols > 0);

  const commonFlagged = result.isCommon || result.commonWords.length > 0;
  setRuleState(
    "common",
    result.isCommon
      ? "Exact Match"
      : result.commonWords.length > 0
        ? "Common Word"
        : "Clean",
    !commonFlagged
  );

  const seqFlagged = result.sequences.length > 0;
  setRuleState("sequence", seqFlagged ? "Flagged (-20)" : "Clean", !seqFlagged);

  const ryFlagged = result.repeats.length > 0 || result.years.length > 0;
  const ryText =
    result.repeats.length > 0 && result.years.length > 0
      ? "Repeat + Year"
      : result.years.length > 0
        ? "Year (-15)"
        : result.repeats.length > 0
          ? "Repeat (-20)"
          : "Clean";
  setRuleState("repeat_year", ryText, !ryFlagged);

  tipsList.innerHTML = "";
  for (const flag of result.flags) {
    const li = document.createElement("li");
    li.className = "tip-flag";
    li.textContent = `Flag: ${flag}`;
    tipsList.appendChild(li);
  }

  if (result.tips.length === 0 && result.flags.length === 0) {
    const li = document.createElement("li");
    li.className = "tip-strong";
    li.textContent = "None. Your password meets all checked rules and pattern checks.";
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
const rateSelect = document.getElementById("guess-rate");

function update() {
  const rate = Number(rateSelect.value) || 1_000_000_000;
  renderResult(evaluatePassword(input.value, rate));
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  update();
});

input.addEventListener("input", update);
rateSelect.addEventListener("change", update);

for (const btn of document.querySelectorAll(".sample-btn")) {
  btn.addEventListener("click", () => {
    input.value = btn.dataset.sample || "";
    update();
  });
}
