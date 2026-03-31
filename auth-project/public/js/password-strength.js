/* password-strength.js — shared client-side password analysis */

const COMMON_PASSWORDS = new Set([
  'password','123456','qwerty','abc123','letmein','monkey','master',
  'dragon','111111','baseball','iloveyou','trustno1','sunshine','princess',
  'welcome','shadow','superman','michael','football','password1','pass123',
  '12345678','123456789','1234567890','qwerty123','admin','login','hello',
]);

const CHARSET_LOWER   = 'abcdefghijklmnopqrstuvwxyz';
const CHARSET_UPPER   = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const CHARSET_DIGITS  = '0123456789';
const CHARSET_SYMBOLS = '!@#$%^&*()_+-=[]{}|;:,.<>?';
const ALL_CHARS = CHARSET_LOWER + CHARSET_UPPER + CHARSET_DIGITS + CHARSET_SYMBOLS;

function charsetSize(pw) {
  let s = 0;
  if (/[a-z]/.test(pw)) s += 26;
  if (/[A-Z]/.test(pw)) s += 26;
  if (/[0-9]/.test(pw)) s += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) s += 32;
  return s;
}

function calcEntropy(pw) {
  const cs = charsetSize(pw);
  if (!cs || !pw.length) return 0;
  return Math.round(pw.length * Math.log2(cs));
}

function charTypes(pw) {
  return (
    (/[a-z]/.test(pw) ? 1 : 0) +
    (/[A-Z]/.test(pw) ? 1 : 0) +
    (/[0-9]/.test(pw) ? 1 : 0) +
    (/[^a-zA-Z0-9]/.test(pw) ? 1 : 0)
  );
}

function analyzePassword(pw) {
  if (!pw) return null;
  const isCommon = COMMON_PASSWORDS.has(pw.toLowerCase());
  const checks = {
    len:      pw.length >= 8,
    upper:    /[A-Z]/.test(pw),
    lower:    /[a-z]/.test(pw),
    num:      /[0-9]/.test(pw),
    sym:      /[^a-zA-Z0-9]/.test(pw),
    norepeat: !/(.)\1\1/.test(pw),
  };
  const met = Object.values(checks).filter(Boolean).length;
  let score = 0;
  if (isCommon || pw.length < 6) { score = 0; }
  else if (met <= 2)              { score = 1; }
  else if (met <= 4)              { score = 2; }
  else                            { score = 3; }

  return { score, checks, isCommon, entropy: calcEntropy(pw), charTypes: charTypes(pw), length: pw.length };
}

const SCORE_COLORS  = ['#f87171', '#fbbf24', '#60a5fa', '#34d399'];
const SCORE_LABELS  = ['Very weak', 'Weak', 'Moderate', 'Strong'];

function generatePassword(length = 16) {
  const required = [
    CHARSET_UPPER[Math.floor(Math.random() * CHARSET_UPPER.length)],
    CHARSET_LOWER[Math.floor(Math.random() * CHARSET_LOWER.length)],
    CHARSET_DIGITS[Math.floor(Math.random() * CHARSET_DIGITS.length)],
    CHARSET_SYMBOLS[Math.floor(Math.random() * CHARSET_SYMBOLS.length)],
  ];
  const rest = Array.from({ length: length - 4 }, () =>
    ALL_CHARS[Math.floor(Math.random() * ALL_CHARS.length)]
  );
  return [...required, ...rest].sort(() => Math.random() - 0.5).join('');
}

// Bind the strength meter UI to a password input
function bindStrengthMeter(opts) {
  const {
    pwInput, bars, strengthTxt, entropyTxt,
    checks, banner, miniStats,
    onUpdate,
  } = opts;

  pwInput.addEventListener('input', () => {
    const pw = pwInput.value;
    const r  = analyzePassword(pw);

    if (!r) {
      bars.forEach(b => { b.className = 'bar'; });
      if (strengthTxt) { strengthTxt.textContent = '—'; strengthTxt.style.color = ''; }
      if (entropyTxt)  entropyTxt.textContent = '';
      if (banner)      { banner.className = 'banner'; banner.innerHTML = ''; }
      if (miniStats)   miniStats.style.display = 'none';
      if (checks) Object.values(checks).forEach(el => { el.classList.remove('ok'); el.querySelector('.dot').textContent = ''; });
      if (onUpdate) onUpdate(null);
      return;
    }

    bars.forEach((b, i) => {
      b.className = 'bar' + (i <= r.score ? ' w' + r.score : '');
    });

    if (strengthTxt) { strengthTxt.textContent = SCORE_LABELS[r.score]; strengthTxt.style.color = SCORE_COLORS[r.score]; }
    if (entropyTxt)  entropyTxt.textContent = r.entropy + ' bits entropy';

    if (checks) {
      const MAP = { len: 'c-len', upper: 'c-upper', lower: 'c-lower', num: 'c-num', sym: 'c-sym', norepeat: 'c-norep' };
      for (const [key, id] of Object.entries(MAP)) {
        const el = checks[id];
        if (!el) continue;
        el.classList.toggle('ok', r.checks[key]);
        el.querySelector('.dot').textContent = r.checks[key] ? '✓' : '';
      }
    }

    if (banner) {
      if (r.isCommon) {
        banner.className = 'banner warn';
        banner.innerHTML = '<span>⚠</span><span>This is one of the most commonly breached passwords.</span>';
      } else if (r.score >= 2) {
        banner.className = 'banner good';
        banner.innerHTML = '<span>✓</span><span>Not found in common password lists.</span>';
      } else {
        banner.className = 'banner';
        banner.innerHTML = '';
      }
    }

    if (miniStats) {
      miniStats.style.display = 'flex';
      miniStats.querySelector('#mini-len').textContent  = r.length;
      miniStats.querySelector('#mini-types').textContent = r.charTypes;
      miniStats.querySelector('#mini-bits').textContent  = r.entropy;
    }

    if (onUpdate) onUpdate(r);
  });
}
