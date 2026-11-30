# entropy-vault

Offline password strength analyzer and generator grounded in Shannon /
character-pool entropy math and crack-time modeling. **100% client-side**:
nothing you type is sent anywhere or stored anywhere — no network, no
cookies, no `localStorage`.

## What it does

1. **Real-time analysis** — type a password and instantly see pool-based
   entropy bits, effective entropy after pattern penalties, and a strength
   tier (`Critical` / `Weak` / `Fair` / `Strong` / `Very Strong`).
2. **Transparent math breakdown** — detected character classes
   (`L`, `N`, `H = L × log₂(N)`), repeated-sequence / keyboard-walk
   penalties, and dictionary / common-pattern warnings, each with its bit cost.
3. **Crack-time estimator** — average time to crack across four threat
   models: online throttled login (10 guesses/s), Argon2id-hashed leak
   (10⁴/s), fast offline GPU rig (10¹⁰/s), nation-state cluster (10¹⁴/s).
   Average guesses = 2^(effectiveBits − 1).
4. **Secure generator** — cryptographically secure passwords via
   `crypto.getRandomValues` with unbiased rejection sampling, length and
   charset toggles, one-click copy, plus a diceware-style passphrase
   generator (4 words from a built-in wordlist).
5. **Side-by-side comparison** — pin a candidate as A and test a tweak
   against it as B, without storing either password anywhere.

## Run it

Just open `index.html` in a browser (or serve the folder with any static
server, e.g. `python3 -m http.server`). No build step, no dependencies.

## Test it

```sh
node test.mjs   # 43 tests, Node 18+
```

The tests cover the spec's acceptance criteria:

1. A 12-character lower+upper+digit password yields `poolSize = 62` and
   `rawBits = 12 × log₂(62)` (≈ 71.45 bits); `"aaaaaaaaaaaa"` is penalised
   down to `Critical`.
2. Crack times scale as `2^(effectiveBits − 1) / guessesPerSecond`, with no
   `NaN`/`Infinity` formatting bugs at 128+ bits.
3. `generateSecurePassword({ length: 20, … }, mockRng)` always returns
   exactly 20 characters with at least one from each enabled class, and no
   password is ever written to storage.

## Math notes

- Pools: lowercase 26, uppercase 26, digits 10, symbols 32 (printable ASCII
  punctuation), unicode 128 (any non-ASCII code point present).
- Penalties: a repeated character adds ~0 new entropy, so a run of length
  *n* costs *(n−1) × log₂(pool)* bits; sequential runs and keyboard walks
  cost 2 bits per extra character; containing a common word costs 12 bits;
  being a common password outright costs 90% of the raw bits.
- Tiers (effective bits): `< 28` Critical, `< 40` Weak, `< 60` Fair,
  `< 80` Strong, `≥ 80` Very Strong.

## License

MIT — see `LICENSE`.
