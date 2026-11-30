/* Entropy Vault — UI (split out of index.html). Uses window.EntropyVault from logic.js. */
(function () {
  var EV = window.EntropyVault;
  var $ = function (id) { return document.getElementById(id); };

  var pinned = null;

  function mask(pw) { return '•'.repeat(Math.min(pw.length, 24)); }

  function render() {
    var pw = $('pwInput').value;
    var r = EV.calculateEntropy(pw);
    var times = EV.estimateCrackTimes(r.effectiveBits);

    // Meter (0-100 bits scale; gradient only at Strong / Very Strong).
    var fill = $('meterFill');
    fill.style.width = Math.min(100, (r.effectiveBits / 100) * 100) + '%';
    fill.className = 'meter-fill' + ((r.tier === 'Strong' || r.tier === 'Very Strong') ? ' strong' : '');
    fill.style.background = r.tier === 'Critical' ? '#D92D20'
      : r.tier === 'Weak' ? '#F04438'
      : r.tier === 'Fair' ? '#DC6803' : '';

    var tierLabel = $('tierLabel');
    tierLabel.textContent = pw ? r.tier : 'Enter a password';
    tierLabel.className = 'tier-' + r.tier.replace(' ', '');
    $('bitsLabel').textContent = pw
      ? r.effectiveBits.toFixed(1) + ' bits effective (' + r.rawBits.toFixed(1) + ' raw)'
      : '— bits';

    $('mBits').textContent = pw ? r.effectiveBits.toFixed(1) : '—';
    $('mBitsSub').textContent = pw ? 'raw ' + r.rawBits.toFixed(1) + ' − penalty ' + r.penaltyBits.toFixed(1) : 'effective';
    $('mPool').textContent = pw ? r.poolSize : '—';
    $('mPoolSub').textContent = pw ? 'L=' + r.length + ' × log₂(' + r.poolSize + ')' : 'character classes';
    $('mLen').textContent = pw ? r.length : '—';
    $('mCrack').textContent = pw ? times[3].display : '—';

    // Class chips.
    var chips = [
      ['lowercase a–z', r.classes.lower, '26'],
      ['UPPERCASE A–Z', r.classes.upper, '26'],
      ['digits 0–9', r.classes.digit, '10'],
      ['symbols', r.classes.symbol, '32'],
      ['unicode', r.classes.unicode, '128']
    ];
    $('classChips').innerHTML = chips.map(function (c) {
      return '<span class="chip' + (c[1] ? ' on' : '') + '">' + c[0] + ' · ' + c[2] + '</span>';
    }).join('');

    // Findings.
    $('findings').innerHTML = r.findings.map(function (f) {
      var cls = /No predictable/.test(f) ? 'good' : 'warn';
      return '<li class="' + cls + '">' + f.replace(/</g, '&lt;') + '</li>';
    }).join('');

    // Crack-time table.
    $('crackTable').innerHTML = times.map(function (t) {
      return '<tr><td>' + t.label + '</td><td class="num">' +
        t.guessesPerSecond.toExponential(0).replace('e+', '×10^') + ' /s</td>' +
        '<td class="num">' + t.display + '</td></tr>';
    }).join('');

    // Comparison slot B = current input.
    $('slotBBits').textContent = pw ? r.effectiveBits.toFixed(1) + ' bits' : '—';
    $('slotBTier').textContent = pw ? r.tier : 'Type a password above';
    $('slotBPass').textContent = pw ? mask(pw) : '';
  }

  $('pwInput').addEventListener('input', render);

  $('toggleVis').addEventListener('click', function () {
    var input = $('pwInput');
    var show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    this.textContent = show ? 'Hide' : 'Show';
    this.setAttribute('aria-pressed', String(show));
  });

  $('pinBtn').addEventListener('click', function () {
    var pw = $('pwInput').value;
    if (!pw) return;
    pinned = pw;
    var r = EV.calculateEntropy(pw);
    $('slotABits').textContent = r.effectiveBits.toFixed(1) + ' bits';
    $('slotATier').textContent = r.tier;
    $('slotATier').className = 'slot-tier tier-' + r.tier.replace(' ', '');
    $('slotAPass').textContent = mask(pw);
  });

  function generate() {
    var opts = {
      length: Math.max(8, Math.min(64, parseInt($('genLen').value, 10) || 20)),
      lower: $('genLower').checked,
      upper: $('genUpper').checked,
      digit: $('genDigit').checked,
      symbol: $('genSymbol').checked
    };
    try {
      $('genOut').value = EV.generateSecurePassword(opts);
      $('phraseOut').textContent = '';
    } catch (e) {
      $('genOut').value = '';
      $('phraseOut').textContent = e.message;
    }
  }

  $('genBtn').addEventListener('click', generate);
  $('generateCta').addEventListener('click', function () {
    document.getElementById('generator').scrollIntoView({ behavior: 'smooth' });
    generate();
  });
  $('genPhraseBtn').addEventListener('click', function () {
    $('phraseOut').innerHTML = 'Passphrase: <code>' + EV.generatePassphrase(4) + '</code>';
    $('genOut').value = '';
  });
  $('copyBtn').addEventListener('click', function () {
    var out = $('genOut');
    if (!out.value) return;
    out.select();
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(out.value);
    } else {
      document.execCommand('copy');
    }
    this.textContent = 'Copied';
    var self = this;
    setTimeout(function () { self.textContent = 'Copy'; }, 1500);
  });
  $('useBtn').addEventListener('click', function () {
    var v = $('genOut').value;
    if (!v) return;
    $('pwInput').value = v;
    render();
    $('pwInput').scrollIntoView({ behavior: 'smooth' });
  });

  render();
})();
