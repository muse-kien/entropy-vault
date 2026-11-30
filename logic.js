// entropy-vault — logic.js
// Offline password strength analysis grounded in Shannon / character-pool
// entropy math. Pure functions, no I/O, no storage: nothing here ever
// writes a password anywhere (no browser storage, no network).
//
// Math model
// ----------
// poolSize  = sum of the pools of the character classes actually present:
//             lower 26, upper 26, digit 10, symbol 32 (printable ASCII
//             punctuation), unicode 128 (any non-ASCII code point present).
// rawBits   = L x log2(poolSize)          (H = L x log2(N))
// penalty   = entropy lost to structure an attacker can predict:
//             repeated runs, sequential runs, keyboard walks, common words.
// effective = max(0, rawBits - penaltyBits)
// tier      = Critical <28, Weak <40, Fair <60, Strong <80, Very Strong >=80
// crack time (average) = 2^(effectiveBits - 1) / guessesPerSecond

(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.EntropyVault = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var POOLS = { lower: 26, upper: 26, digit: 10, symbol: 32, unicode: 128 };
  var SYMBOLS = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

  var COMMON_PASSWORDS = [
    'password', '123456', '123456789', '12345678', '12345', '1234567',
    'qwerty', 'qwertyuiop', 'abc123', '111111', '123123', 'admin',
    'letmein', 'welcome', 'monkey', 'dragon', 'football', 'iloveyou',
    'sunshine', 'master', '1qaz2wsx', 'trustno1', 'superman', 'michael',
    'jordan', 'shadow', 'killer', 'charlie', 'jessica', 'princess',
    'qazwsx', 'password1', '1234', '1234567890', '000000', '696969',
    'starwars', 'whatever', 'freedom', 'hello', 'solo', 'batman'
  ];

  // Diceware-style wordlist: 192 common English words (curated, memorable).
  var WORDLIST = ('apple banana river mountain ocean forest garden bridge candle '
    + 'silver golden copper iron marble crystal velvet silk cotton feather stone '
    + 'eagle falcon wolf bear lion tiger horse deer rabbit fox owl crow raven '
    + 'sunset sunrise moonlight starlight thunder lightning rainbow storm cloud '
    + 'meadow valley desert island harbor castle tower temple palace village '
    + 'market square circle triangle compass anchor sailor captain pirate wizard '
    + 'knight archer hunter farmer baker singer dancer painter writer reader '
    + 'coffee tea honey sugar lemon ginger pepper salt bread cheese butter '
    + 'summer winter autumn spring morning evening midnight twilight dawn dusk '
    + 'happy lucky clever brave gentle quiet swift rapid steady calm bold keen '
    + 'amber coral jade ruby pearl opal topaz garnet emerald sapphire onyx '
    + 'piano guitar violin drum flute trumpet banjo harp cello organ '
    + 'rocket planet comet meteor galaxy nebula quasar pulsar zenith orbit '
    + 'lantern beacon signal beacon harbor anchor rudder sail mast keel hull '
    + 'meadow prairie canyon glacier volcano lagoon reef shore beach cliff '
    + 'tulip rose daisy lily iris violet orchid lotus maple oak pine birch '
    + 'walnut almond chestnut hazel pecan cashew pistachio cocoa vanilla '
    + 'pepper ginger nutmeg cinnamon clove basil thyme rosemary sage mint '
    + 'marble granite basalt slate quartz flint chalk clay sand gravel '
    + 'falcon heron crane stork ibis egret osprey kite hawk sparrow finch').split(' ');

  var KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890'];

  function log2(x) { return Math.log(x) / Math.LN2; }

  function analyzeCharset(password) {
    var classes = { lower: false, upper: false, digit: false, symbol: false, unicode: false };
    for (var i = 0; i < password.length; i++) {
      var ch = password[i];
      var code = password.charCodeAt(i);
      if (code > 127) { classes.unicode = true; continue; }
      if (ch >= 'a' && ch <= 'z') classes.lower = true;
      else if (ch >= 'A' && ch <= 'Z') classes.upper = true;
      else if (ch >= '0' && ch <= '9') classes.digit = true;
      else classes.symbol = true;
    }
    var poolSize = 0;
    Object.keys(classes).forEach(function (k) { if (classes[k]) poolSize += POOLS[k]; });
    return { poolSize: poolSize, classes: classes, length: password.length };
  }

  // Find maximal runs of the same character (length >= 2).
  function findRepeatedRuns(password) {
    var runs = [];
    var i = 0;
    while (i < password.length) {
      var j = i + 1;
      while (j < password.length && password[j] === password[i]) j++;
      if (j - i >= 2) runs.push({ char: password[i], start: i, length: j - i });
      i = j;
    }
    return runs;
  }

  // Find ascending/descending sequential runs (length >= 3) in letters/digits.
  function findSequentialRuns(password) {
    var runs = [];
    var lower = password.toLowerCase();
    var i = 0;
    while (i < lower.length - 2) {
      var d = lower.charCodeAt(i + 1) - lower.charCodeAt(i);
      if ((d === 1 || d === -1) && /[a-z0-9]/.test(lower[i])) {
        var j = i + 1;
        while (j + 1 < lower.length &&
          lower.charCodeAt(j + 1) - lower.charCodeAt(j) === d &&
          /[a-z0-9]/.test(lower[j + 1])) j++;
        if (j - i + 1 >= 3) {
          runs.push({ text: password.slice(i, j + 1), start: i, length: j - i + 1 });
          i = j;
          continue;
        }
      }
      i++;
    }
    return runs;
  }

  // Find keyboard-walk substrings (length >= 3) on QWERTY rows, either direction.
  function findKeyboardWalks(password) {
    var walks = [];
    var lower = password.toLowerCase();
    KEYBOARD_ROWS.forEach(function (row) {
      [row, row.split('').reverse().join('')].forEach(function (seq) {
        for (var len = Math.min(lower.length, seq.length); len >= 3; len--) {
          for (var s = 0; s + len <= seq.length; s++) {
            var sub = seq.slice(s, s + len);
            var idx = lower.indexOf(sub);
            if (idx !== -1) walks.push({ text: sub, start: idx, length: len });
          }
        }
      });
    });
    // Keep only the longest walk per start position (avoid double counting).
    var best = {};
    walks.forEach(function (w) {
      if (!best[w.start] || best[w.start].length < w.length) best[w.start] = w;
    });
    return Object.keys(best).map(function (k) { return best[k]; });
  }

  function detectPatternPenalties(password, commonList) {
    commonList = commonList || COMMON_PASSWORDS;
    var findings = [];
    var penaltyBits = 0;
    if (!password) return { penaltyBits: 0, findings: ['Empty password — no entropy at all.'] };

    var charset = analyzeCharset(password);
    var perChar = charset.poolSize > 1 ? log2(charset.poolSize) : 0;

    // Repeated runs: a repeated character adds ~0 new entropy.
    findRepeatedRuns(password).forEach(function (run) {
      var p = (run.length - 1) * perChar;
      penaltyBits += p;
      findings.push('Repeated run "' + run.char + '" x' + run.length +
        ' (position ' + run.start + '): -' + p.toFixed(1) + ' bits');
    });

    // Sequential runs.
    findSequentialRuns(password).forEach(function (run) {
      var p = (run.length - 2) * 2;
      penaltyBits += p;
      findings.push('Sequential run "' + run.text + '": -' + p.toFixed(1) + ' bits');
    });

    // Keyboard walks.
    findKeyboardWalks(password).forEach(function (walk) {
      var p = (walk.length - 2) * 2;
      penaltyBits += p;
      findings.push('Keyboard walk "' + walk.text + '": -' + p.toFixed(1) + ' bits');
    });

    // Common passwords / dictionary words.
    var lower = password.toLowerCase();
    if (commonList.indexOf(lower) !== -1) {
      var pFull = charset.length * perChar * 0.9;
      penaltyBits += pFull;
      findings.push('Password is itself a common password: -' + pFull.toFixed(1) + ' bits');
    } else {
      commonList.forEach(function (word) {
        if (word.length >= 4 && lower.indexOf(word) !== -1) {
          penaltyBits += 12;
          findings.push('Contains common word "' + word + '": -12.0 bits');
        }
      });
    }

    if (findings.length === 0) findings.push('No predictable patterns detected.');
    return { penaltyBits: penaltyBits, findings: findings };
  }

  function tierFor(bits) {
    if (bits < 28) return 'Critical';
    if (bits < 40) return 'Weak';
    if (bits < 60) return 'Fair';
    if (bits < 80) return 'Strong';
    return 'Very Strong';
  }

  function calculateEntropy(password, commonList) {
    var charset = analyzeCharset(password);
    var rawBits = charset.length * (charset.poolSize > 1 ? log2(charset.poolSize) : 0);
    var penalties = detectPatternPenalties(password, commonList);
    var effectiveBits = Math.max(0, rawBits - penalties.penaltyBits);
    return {
      rawBits: rawBits,
      effectiveBits: effectiveBits,
      penaltyBits: penalties.penaltyBits,
      poolSize: charset.poolSize,
      classes: charset.classes,
      length: charset.length,
      tier: tierFor(effectiveBits),
      findings: penalties.findings
    };
  }

  // Threat models: guesses per second an attacker can try.
  var THREAT_MODELS = [
    { id: 'online', label: 'Online (throttled login)', guessesPerSecond: 10 },
    { id: 'argon2id', label: 'Argon2id-hashed leak', guessesPerSecond: 1e4 },
    { id: 'gpu', label: 'Fast offline GPU rig', guessesPerSecond: 1e10 },
    { id: 'nation', label: 'Nation-state cluster', guessesPerSecond: 1e14 }
  ];

  function formatDuration(seconds) {
    if (!isFinite(seconds)) return 'effectively never';
    if (seconds < 0.001) return 'instant';
    var yearSeconds = 365.25 * 24 * 3600;
    if (seconds / yearSeconds >= 1e6) {
      return '≈ ' + formatLargeYears(seconds / yearSeconds) + ' years';
    }
    var units = [
      ['century', 'centuries', 100 * yearSeconds],
      ['year', 'years', yearSeconds],
      ['month', 'months', 30.44 * 24 * 3600],
      ['day', 'days', 24 * 3600],
      ['hour', 'hours', 3600],
      ['minute', 'minutes', 60],
      ['second', 'seconds', 1]
    ];
    for (var i = 0; i < units.length; i++) {
      var value = seconds / units[i][2];
      if (value >= 1) {
        var rounded = value >= 100 ? Math.round(value) : Math.round(value * 10) / 10;
        return rounded.toLocaleString('en-US') + ' ' + (rounded === 1 ? units[i][0] : units[i][1]);
      }
    }
    return Math.round(seconds * 1000) + ' ms';
  }

  function formatLargeYears(years) {
    if (years >= 1e12) return '10^' + Math.floor(Math.log10(years));
    if (years >= 1e9) return (years / 1e9).toFixed(1) + ' billion';
    return (years / 1e6).toFixed(1) + ' million';
  }

  function estimateCrackTimes(effectiveBits) {
    var bits = Math.max(0, effectiveBits);
    // Average guesses = 2^(bits-1); compute in log space to stay finite.
    var log10Guesses = (bits - 1) * Math.LOG10E * Math.LN2; // (bits-1)*log10(2)
    return THREAT_MODELS.map(function (model) {
      var log10Seconds = log10Guesses - Math.log10(model.guessesPerSecond);
      var seconds = log10Seconds > 300 ? Infinity : Math.pow(10, log10Seconds);
      var label;
      if (log10Seconds > 300) {
        label = '≈ 10^' + Math.floor(log10Seconds - Math.log10(365.25 * 24 * 3600)) + ' years';
      } else {
        label = formatDuration(seconds);
      }
      return {
        id: model.id,
        label: model.label,
        guessesPerSecond: model.guessesPerSecond,
        seconds: seconds,
        display: label
      };
    });
  }

  function defaultRandomBytes(n) {
    var cryptoObj = (typeof crypto !== 'undefined' && crypto.getRandomValues)
      ? crypto
      : (typeof require === 'function' ? require('crypto').webcrypto : null);
    if (!cryptoObj) throw new Error('No secure RNG available');
    return cryptoObj.getRandomValues(new Uint8Array(n));
  }

  // Unbiased rejection sampling: draw bytes, reject values that would bias
  // the modulo, so every character in the pool is equally likely.
  function randomIndex(n, randomBytesFn) {
    var max = 256 - (256 % n);
    for (;;) {
      var b = randomBytesFn(1)[0];
      if (b < max) return b % n;
    }
  }

  function buildCharset(options) {
    var chars = '';
    if (options.lower !== false) chars += 'abcdefghijklmnopqrstuvwxyz';
    if (options.upper) chars += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (options.digit) chars += '0123456789';
    if (options.symbol) chars += SYMBOLS;
    return chars;
  }

  function generateSecurePassword(options, randomBytesFn) {
    options = options || {};
    var length = options.length || 16;
    var rng = randomBytesFn || defaultRandomBytes;
    var classes = [];
    if (options.lower !== false) classes.push('abcdefghijklmnopqrstuvwxyz');
    if (options.upper) classes.push('ABCDEFGHIJKLMNOPQRSTUVWXYZ');
    if (options.digit) classes.push('0123456789');
    if (options.symbol) classes.push(SYMBOLS);
    if (classes.length === 0) throw new Error('Enable at least one character class');
    if (length < classes.length) throw new Error('Length must cover each enabled class');
    var pool = classes.join('');
    var out = new Array(length);
    // Fill with unbiased draws from the full pool.
    for (var i = 0; i < length; i++) out[i] = pool[randomIndex(pool.length, rng)];
    // Guarantee at least one character from each enabled class, placed at
    // random positions.
    var positions = [];
    for (var p = 0; p < length; p++) positions.push(p);
    for (var c = 0; c < classes.length; c++) {
      var slot = positions.splice(randomIndex(positions.length, rng), 1)[0];
      out[slot] = classes[c][randomIndex(classes[c].length, rng)];
    }
    return out.join('');
  }

  function generatePassphrase(wordCount, randomBytesFn) {
    var count = wordCount || 4;
    var rng = randomBytesFn || defaultRandomBytes;
    var words = [];
    for (var i = 0; i < count; i++) {
      words.push(WORDLIST[randomIndex(WORDLIST.length, rng)]);
    }
    return words.join('-');
  }

  return {
    POOLS: POOLS,
    COMMON_PASSWORDS: COMMON_PASSWORDS,
    WORDLIST: WORDLIST,
    THREAT_MODELS: THREAT_MODELS,
    analyzeCharset: analyzeCharset,
    detectPatternPenalties: detectPatternPenalties,
    calculateEntropy: calculateEntropy,
    estimateCrackTimes: estimateCrackTimes,
    generateSecurePassword: generateSecurePassword,
    generatePassphrase: generatePassphrase,
    formatDuration: formatDuration
  };
});
