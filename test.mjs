// entropy-vault — test.mjs (Node, no dependencies)
// Run: node test.mjs
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const require = createRequire(import.meta.url);
const logic = require('./logic.js');

const __dirname = path.dirname(fileURLToPath(import.meta.url));
let passed = 0;
let failed = 0;

function check(name, cond, extra) {
  if (cond) { passed++; console.log('  ok  ' + name); }
  else { failed++; console.log('FAIL  ' + name + (extra ? ' — ' + extra : '')); }
}

function approx(a, b, eps) { return Math.abs(a - b) <= eps; }

// --- Acceptance test 1 ----------------------------------------------------
// 12-char lower+upper+digit -> poolSize 62, rawBits = 12*log2(62) ~ 71.45.
// "aaaaaaaaaaaa" gets a severe penalty -> Critical or Weak.
{
  // Use a clean mixed 12-char password with no pattern: 'aB3dE5gH7jK9'
  const mixed = logic.calculateEntropy('aB3dE5gH7jK9');
  check('AT1 poolSize is 62 for lower+upper+digit', mixed.poolSize === 62, 'got ' + mixed.poolSize);
  check('AT1 rawBits = 12*log2(62) ~ 71.45', approx(mixed.rawBits, 12 * Math.log2(62), 0.01),
    'got ' + mixed.rawBits.toFixed(2));
  check('AT1 mixed 12-char is Strong tier', mixed.tier === 'Strong', 'got ' + mixed.tier);
  const rep = logic.calculateEntropy('aaaaaaaaaaaa');
  check('AT1 "aaaaaaaaaaaa" penalised to Critical or Weak',
    rep.tier === 'Critical' || rep.tier === 'Weak',
    'got ' + rep.tier + ' (' + rep.effectiveBits.toFixed(1) + ' bits)');
  check('AT1 repeated-run penalty is severe', rep.penaltyBits > 40, 'penalty ' + rep.penaltyBits.toFixed(1));
}

// --- Acceptance test 2 ----------------------------------------------------
// Crack time scales as 2^(effectiveBits-1)/gps, no NaN/Infinity at 128+ bits.
{
  const t60 = logic.estimateCrackTimes(60);
  const t61 = logic.estimateCrackTimes(61);
  check('AT2 four threat models returned', t60.length === 4);
  t60.forEach((m, i) => {
    check('AT2 model ' + m.id + ' doubles per +1 bit',
      approx(t61[i].seconds / m.seconds, 2, 0.001), 'ratio ' + (t61[i].seconds / m.seconds));
    check('AT2 model ' + m.id + ' has finite seconds + display',
      isFinite(m.seconds) && typeof m.display === 'string' && m.display.length > 0);
  });
  // Slower model (online 10/s) must be slower than GPU rig (1e10/s).
  check('AT2 online slower than GPU', t60[0].seconds > t60[2].seconds);
  const t128 = logic.estimateCrackTimes(128);
  t128.forEach((m) => {
    check('AT2 128-bit ' + m.id + ' no NaN/Infinity in display',
      !/NaN|Infinity/.test(m.display), 'got ' + m.display);
  });
  const t256 = logic.estimateCrackTimes(256);
  check('AT2 256-bit formats without NaN/Infinity',
    t256.every((m) => !/NaN|Infinity/.test(m.display)), t256.map((m) => m.display).join(' | '));
}

// --- Acceptance test 3 ----------------------------------------------------
// Generator: exact length, all enabled classes, deterministic mock RNG,
// never writes to localStorage.
{
  let counter = 0;
  const mockRng = (n) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = (counter++ * 37 + 11) % 256;
    return out;
  };
  const pw = logic.generateSecurePassword(
    { length: 20, lower: true, upper: true, digit: true, symbol: true }, mockRng);
  check('AT3 generated length is exactly 20', pw.length === 20, 'got ' + pw.length);
  check('AT3 contains lowercase', /[a-z]/.test(pw));
  check('AT3 contains uppercase', /[A-Z]/.test(pw));
  check('AT3 contains digit', /[0-9]/.test(pw));
  check('AT3 contains symbol', /[^A-Za-z0-9]/.test(pw));
  // Deterministic: same mock RNG sequence -> same password.
  counter = 0;
  const pw2 = logic.generateSecurePassword(
    { length: 20, lower: true, upper: true, digit: true, symbol: true }, mockRng);
  check('AT3 deterministic with same mock RNG', pw === pw2);
  // No localStorage anywhere in shipped code.
  const logicSrc = readFileSync(path.join(__dirname, 'logic.js'), 'utf8');
  const htmlSrc = readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  check('AT3 logic.js never touches localStorage', !/localStorage/.test(logicSrc));
  check('AT3 index.html never touches localStorage', !/localStorage/.test(htmlSrc));
  check('AT3 no password is persisted (no sessionStorage either)',
    !/sessionStorage/.test(logicSrc) && !/sessionStorage/.test(htmlSrc));
}

// --- Charset analysis -----------------------------------------------------
{
  const c = logic.analyzeCharset('aB3!');
  check('charset pools: lower+upper+digit+symbol = 94', c.poolSize === 94, 'got ' + c.poolSize);
  check('charset classes detected', c.classes.lower && c.classes.upper && c.classes.digit && c.classes.symbol);
  const uni = logic.analyzeCharset('pässwörd');
  check('charset unicode class detected', uni.classes.unicode === true);
  check('charset empty password pool is 0', logic.analyzeCharset('').poolSize === 0);
}

// --- Pattern detection ----------------------------------------------------
{
  const seq = logic.detectPatternPenalties('abcd1234', []);
  check('sequential run "abcd" penalised', seq.penaltyBits > 0 && /Sequential/.test(seq.findings.join(' ')));
  const kb = logic.detectPatternPenalties('qwerty99', []);
  check('keyboard walk "qwerty" penalised', kb.penaltyBits > 0 && /Keyboard/.test(kb.findings.join(' ')));
  const common = logic.detectPatternPenalties('password', logic.COMMON_PASSWORDS);
  check('common password itself heavily penalised', common.penaltyBits > 20, 'penalty ' + common.penaltyBits.toFixed(1));
  const sub = logic.detectPatternPenalties('myDragon99!', logic.COMMON_PASSWORDS);
  check('common substring "dragon" penalised', /dragon/.test(sub.findings.join(' ')));
  const clean = logic.detectPatternPenalties('xQ9!mZ2#vL8$', []);
  check('clean random password: no findings except none-detected',
    clean.findings.length === 1 && /No predictable/.test(clean.findings[0]));
}

// --- Tiers & crack-time sanity --------------------------------------------
{
  check('empty password is Critical', logic.calculateEntropy('').tier === 'Critical');
  const strong = logic.calculateEntropy('Tr7$kQ9!wX2#mZ8v');
  check('18-char random mixed is Very Strong', strong.tier === 'Very Strong', 'got ' + strong.tier);
  check('crack time grows with bits',
    logic.estimateCrackTimes(80)[2].seconds > logic.estimateCrackTimes(40)[2].seconds);
}

// --- Passphrase generator -------------------------------------------------
{
  let i = 0;
  const mockRng = (n) => {
    const out = new Uint8Array(n);
    for (let k = 0; k < n; k++) out[k] = (i++ * 53 + 7) % 256;
    return out;
  };
  const phrase = logic.generatePassphrase(4, mockRng);
  check('passphrase has 4 words', phrase.split('-').length === 4, 'got ' + phrase);
  check('passphrase words come from wordlist',
    phrase.split('-').every((w) => logic.WORDLIST.includes(w)));
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
