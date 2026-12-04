const passwordInput = document.querySelector("#password");
const visibilityButton = document.querySelector("#toggle-visibility");
const strengthLabel = document.querySelector("#strength-label");
const strengthMessage = document.querySelector("#strength-message");
const meter = document.querySelector(".strength-meter");
const checkItems = [...document.querySelectorAll(".check-list li")];
const generateButton = document.querySelector("#generate-password");
const generatedResult = document.querySelector("#generated-result");
const generatedPassword = document.querySelector("#generated-password");
const copyButton = document.querySelector("#copy-password");
const copyStatus = document.querySelector("#copy-status");

const commonPasswords = new Set([
  "123456", "123456789", "12345678", "password", "password1", "qwerty",
  "qwerty123", "111111", "123123", "admin", "letmein", "welcome",
  "iloveyou", "abc123", "monkey", "dragon", "password123"
]);

const strengthLevels = [
  { label: "Very weak", color: "#df6c61", message: "This password is easy to guess. Try a longer, less predictable one." },
  { label: "Weak", color: "#e89a5d", message: "Add more length and variety to make it harder to guess." },
  { label: "Fair", color: "#e0bd57", message: "Getting there. A few more changes can make it much stronger." },
  { label: "Good", color: "#77ac71", message: "Good start. More length will make this password even safer." },
  { label: "Strong", color: "#38865c", message: "Strong password. Make sure it is unique to this account." }
];

function isSequential(value) {
  const lowered = value.toLowerCase();
  const sequences = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"];
  return sequences.some(sequence => {
    for (let index = 0; index <= sequence.length - 4; index += 1) {
      const part = sequence.slice(index, index + 4);
      if (lowered.includes(part) || lowered.includes([...part].reverse().join(""))) return true;
    }
    return false;
  });
}

function evaluatePassword(password) {
  const checks = {
    length: password.length >= 12,
    long: password.length >= 16,
    case: /[a-z]/.test(password) && /[A-Z]/.test(password),
    number: /\d/.test(password),
    symbol: /[^A-Za-z0-9]/.test(password),
    unique: password.length > 0 &&
      !commonPasswords.has(password.toLowerCase()) &&
      !/(.)\1{2,}/.test(password) &&
      !isSequential(password)
  };

  if (!password) return { checks, score: 0, empty: true };

  let score = 0;
  if (password.length >= 8) score += 1;
  if (checks.length) score += 1;
  if (checks.long) score += 1;
  if (checks.case) score += 1;
  if (checks.number || checks.symbol) score += 1;
  if (checks.number && checks.symbol) score += 1;
  if (checks.unique) score += 1;
  if (!checks.unique || commonPasswords.has(password.toLowerCase())) score = Math.min(score, 1);

  const normalizedScore = Math.min(4, Math.floor(score * 4 / 7));
  return { checks, score: normalizedScore, empty: false };
}

function renderStrength() {
  const { checks, score, empty } = evaluatePassword(passwordInput.value);
  checkItems.forEach(item => item.classList.toggle("passed", checks[item.dataset.check]));
  meter.setAttribute("aria-valuenow", empty ? "0" : String(Math.min(4, score + 1)));

  [...meter.children].forEach((segment, index) => {
    segment.style.background = !empty && index <= score ? strengthLevels[score].color : "";
  });

  if (empty) {
    strengthLabel.textContent = "Waiting for password";
    strengthLabel.style.color = "";
    strengthMessage.textContent = "Start typing to see how your password holds up.";
    return;
  }

  strengthLabel.textContent = strengthLevels[score].label;
  strengthLabel.style.color = strengthLevels[score].color;
  strengthMessage.textContent = strengthLevels[score].message;
}

function randomInt(max) {
  const range = 256;
  const limit = range - (range % max);
  const bytes = new Uint8Array(1);
  let value;
  do {
    crypto.getRandomValues(bytes);
    value = bytes[0];
  } while (value >= limit);
  return value % max;
}

function generateStrongPassword(length = 20) {
  const groups = ["abcdefghijkmnopqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", "!@#$%&*+-_=.?"];
  const characters = groups.join("");
  const password = groups.map(group => group[randomInt(group.length)]);
  while (password.length < length) password.push(characters[randomInt(characters.length)]);

  for (let index = password.length - 1; index > 0; index -= 1) {
    const swapIndex = randomInt(index + 1);
    [password[index], password[swapIndex]] = [password[swapIndex], password[index]];
  }
  return password.join("");
}

passwordInput.addEventListener("input", renderStrength);

visibilityButton.addEventListener("click", () => {
  const showPassword = passwordInput.type === "password";
  passwordInput.type = showPassword ? "text" : "password";
  visibilityButton.setAttribute("aria-label", showPassword ? "Hide password" : "Show password");
  visibilityButton.setAttribute("aria-pressed", String(showPassword));
});

generateButton.addEventListener("click", () => {
  generatedPassword.textContent = generateStrongPassword();
  generatedResult.hidden = false;
  copyStatus.textContent = "";
  copyButton.textContent = "Copy";
});

copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(generatedPassword.textContent);
    copyButton.textContent = "Copied";
    copyStatus.textContent = "Copied to clipboard.";
  } catch (error) {
    copyStatus.textContent = "Clipboard access is unavailable. Select and copy the password instead.";
    console.error("Could not copy generated password to clipboard.", error);
  }
});

renderStrength();
