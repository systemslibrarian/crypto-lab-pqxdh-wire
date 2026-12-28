# PQXDH Wire

## What It Is

PQXDH Wire is an interactive, browser-only walkthrough of Signal's PQXDH Revision 3 key agreement. It runs four X25519 agreements, strict Ed25519 prekey signatures, ML-KEM-1024, HKDF-SHA-512, and AES-256-GCM with real cryptographic implementations. Alice and Bob derive the session key in separate modules and compare all 32 bytes.

The lab teaches one boundary: adding an independent post-quantum KEM secret to the X3DH transcript prevents a modeled future curve break from recovering the initial session key. The curve and lattice breaks are explicitly modeled by handing private values to an adversary module; no quantum algorithm runs in the browser.

This is not production cryptography. It uses Ed25519 instead of XEdDSA and standardized FIPS 203 ML-KEM-1024 instead of Revision 3's example CRYSTALS-KYBER-1024. Kyber round 3 and ML-KEM are not wire-compatible. The classroom HKDF label uses the five-byte application component `PQXDH`. Revision 3 §2.1 requires at least eight ASCII bytes for that component. Reset best-effort overwrites the live handshake's retained secret arrays and removes rendered key text, but JavaScript cannot guarantee secure erasure; reload discards the page context.

## Exhibits

1. **Live handshake** — publish Bob's signed bundle, derive Alice's four DH outputs and KEM secret, send the initial message, derive independently as Bob, and compare the session keys.
2. **Adversary workbench** — grant a model every X25519 private key, then separately grant the ML-KEM shared secret and watch the adversary recompute only when all inputs exist.
3. **Break it yourself** — three checks:
   - **Break real checks** — corrupt the signed ML-KEM prekey and flip a ciphertext bit against the actual Ed25519, ML-KEM, and AES-GCM paths.
   - **Reuse the fallback** — exhaust one-time PQ prekeys and watch the page measure three facts before it says anything: that the served key really is the last-resort key, that both sessions cite one PQ prekey id, and that the per-session KEM secrets still differ. It does not claim reuse alone reveals either session key.
4. **What PQXDH does not buy** — two missing guarantees:
   - **Forge authentication** — grant an active model Bob's classical signing and curve identity secrets; every check passes while Alice talks to the adversary.
   - **Follow the ratchet** — run a reduced three-step X25519 root-key model. The adversary keeps its own root chain, advanced only from the public transcript plus whatever the model grants it, so `HEALED` and `NO RECOVERY — OBSERVER STILL READS EACH ROOT` are outcomes of comparing the two chains. Root changes alone do not establish recovery.
5. **Byte-level difference** — inspect the 32-byte KDF addition and the 1,568-byte KEM ciphertext. For X25519, the full KDF inputs are 160 and 192 bytes with DH4, or 128 and 160 bytes without it. The initial message also references the PQ prekey. Total overhead depends on the encoding.
6. **Challenge** — write a Python program that says which broken keys are enough to read a recorded session, and which are enough to pose as Bob, and measure it over fresh games. See [below](#challenge-predict-which-breaks-are-enough).

The two prekey signatures are checked under the bundle’s supplied signing key. Verifying the intended contact’s identity key requires a separate authenticated channel (§4.1). Each peer reconstructs AES-GCM associated data locally from the two raw 32-byte X25519 keys and the 1,568-byte ML-KEM key. The resulting 1,632 bytes are separate from the transmitted fields. Revision 3 requires including the encoded KEM key when the KEM ciphertext itself does not bind it (§§3.3–3.4, 4.12).

Revision 3 discards both peers’ DH outputs and KEM shared secrets after key derivation. Alice also discards her ephemeral private key, and Bob discards any consumed one-time private prekeys after successful authentication (§§3.3–3.4). The teaching view retains these values until Reset attempts to overwrite them.

## When to Use It

Use this lab to learn the boundary between PQXDH's post-quantum initial-key confidentiality and its classical authentication, to inspect Revision 3's transcript ordering, or to test how implicit rejection surfaces at the first AEAD.

Do not use this code as a messaging protocol, a libsignal-compatible implementation, a Double Ratchet implementation, or evidence that a real quantum computer has broken X25519 or ML-KEM. Production systems need reviewed protocol state, serialization, erasure, side-channel controls, prekey-server behavior, replay handling, and a production cryptographic backend.

## Live Demo

[Open PQXDH Wire on GitHub Pages](https://systemslibrarian.github.io/crypto-lab-pqxdh-wire/).

Complete the five handshake steps, inspect every KDF input, enable each adversary capability, then run the signature, KEM-ciphertext, prekey-reuse, impersonation, and ratchet fixtures.

Every outcome the page renders carries a `data-verdict` marker and every number it renders carries a `data-claim` marker, and every marker of either kind is killed by a recorded mutation (below). No verdict and no measurement on this page is a constant.

## Challenge: Predict Which Breaks Are Enough

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-pqxdh-wire/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| eight attackers, each with a goal, the private keys that it has, whether it has the ML-KEM secret, and the pairs of keys behind the DH values | a list of eight answers, in the same order: `True` if the attacker succeeds |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then runs every session with the same handshake code as the exhibits and lets each attacker try with exactly the keys that it has.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | Reading needs one private key of every pair and the lattice break. Posing as Bob needs his signing key and his identity key, and no lattice break. |
| The starter, which answers `False` for every attacker | none | In every game three or four attackers succeed. |
| A program that asks for both private keys of a pair | none | Every game has an attacker that reads with one key of a pair. |
| The best guess without the facts | 1 in 126 | The answers are drawn first. The 126 lists with three or four `True` are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about what follows once a key is broken, and not about how hard that is.

The rules of the game are in `src/challenge/which-breaks.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `pqxdh-wire-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else, so it uses its own X25519, XEdDSA signatures instead of Ed25519, an X25519 stand-in for ML-KEM, and HMAC-SHA-256 instead of AES-GCM. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- A bad signed prekey must abort Alice before key agreement.
- A modified ML-KEM ciphertext produces a pseudorandom rejected secret; the mismatch appears at AES-GCM authentication, not as a decapsulation error.
- Reusing the signed last-resort PQ prekey widens the impact of a later private-key compromise compared with deleting a one-time key.
- PQXDH authentication is not quantum-secure. An active quantum adversary that forges the classical identity signature can impersonate Bob while all checks pass.
- A classical X25519 Double Ratchet step provides classical post-compromise healing, not post-quantum healing. Signal's SPQR and Triple Ratchet address that later phase.
- Omitting `F`, changing the DH order, or failing to bind the KEM public key in associated data changes the protocol transcript.

## Real-World Usage

Signal introduced PQXDH to resist harvest-now-decrypt-later attacks against asynchronous session setup. This lab pins the public specification at Revision 3, dated 2023-05-24 and last updated 2024-01-23. Signal's implementation uses a Kyber-1024 profile; this browser lab deliberately uses the standardized, non-wire-compatible ML-KEM-1024 primitive and labels that deviation throughout.

Signal announced SPQR and the Triple Ratchet on 2025-10-02 to add post-quantum forward secrecy and post-compromise security after session setup.

The specifications on either side of this handshake:

- [Signal X3DH specification](https://signal.org/docs/specifications/x3dh/) — the classical handshake PQXDH extends.
- [Signal Double Ratchet specification](https://signal.org/docs/specifications/doubleratchet/) — the post-handshake ratchet modeled here only at one reduced boundary.
- [Signal Protocol and Post-Quantum Ratchets](https://signal.org/blog/spqr/) — where SPQR and the Triple Ratchet take the story next.

## Research update — 15 November 2026

[Cheval, Jacomme and Richards, ePrint 2026/727](https://eprint.iacr.org/2026/727) (full version of an IEEE S&P 2026 paper, posted 14 April 2026) analysed the Double Ratchet composed with PQXDH in ProVerif and reported two forward-secrecy weaknesses in libsignal's handling of the PQXDH initial message, both of which they say Signal fixed in libsignal within a week of the report: a PQXDH initial message for a session with no one-time curve prekey could be replayed by mangling Alice's X25519 ephemeral public key with a small-order component, so Bob derived two sessions with the same SK (closed by a torsion-free key check); and an unconfirmed initial state holding Bob's signed-prekey private key could be committed to memory when the confirmation ciphertext was tried against other sessions (closed by no longer trying them). Both need a later compromise of stored state to matter — the authors stress the weak-state issue does not affect secrecy or authentication without one — and the replay hit sessions that had no one-time curve prekey and used the signed last-resort PQ prekey. The weak-state issue additionally requires the ML-KEM/Kyber component to be broken: the paper frames it, under the assumption that Kyber is insecure and X25519 is secure, as a loss of PQXDH's hybrid forward secrecy. Exhibit 3 here reuses that last-resort key but measures only the reuse itself; this single-session lab has no Sesame layer, no replay handling and no torsion-free check, so neither attack nor its fix is demonstrated, and the paper does not change what exhibits 1 and 2 show about a modeled curve break.

## How to Run Locally

Requires Node.js 22 or newer.

```bash
npm ci
npm run dev
```

Vite prints the local URL. To run every gate exactly as CI does:

```bash
npm run test:coverage
npm run build
npx playwright install chromium
npm run test:a11y
```

To see a verdict fail, apply one of the recorded mutations and rerun. `CI=1` is
required: it turns off Playwright's `reuseExistingServer`, so the suite cannot
hit a stale server built from unmutated code and report a survivor.

```bash
npm run mutate list
npm run mutate apply ratchet-grant-is-not-a-recovery
CI=1 npm run test:verdicts     # ratchet-heal must fail on its own assertion
npm run mutate revert ratchet-grant-is-not-a-recovery
```

`npm run test:verdicts` and the full suite both run `e2e/verdicts.spec.ts`, which
is what the runtime coverage rule in `globalTeardown` reads. A narrowed run that
leaves that file out cannot answer the rule and says so rather than passing
quietly.

## Build & Verify

Without the Challenge, the repository has **53 executable tests**: 25 Vitest unit/correctness tests and 28 Playwright tests (2 accessibility, 9 claims, 13 per-marker, 4 verdict-coverage), plus one run-scoped coverage rule checked in `globalTeardown` rather than as a test.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 16 tests of the Python kit, which run with `npm run test:coverage` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

V8 coverage over the cryptographic, protocol, model, and verification modules is 96.57% statements, 96.55% branches, 91.42% functions, and 96.94% lines. CI enforces floors of 90% statements, 85% branches, 85% functions, and 90% lines.

Three specification known-answer tests are pinned in source:

- RFC 7748 X25519 test vector.
- RFC 5869 HKDF test case 1.
- NIST ACVP FIPS 203 ML-KEM-1024 keyGen `tgId 3 / tcId 51`, checked against digests of the complete 1,568-byte encapsulation key and 3,168-byte decapsulation key.

The remaining correctness tests cover independent Alice/Bob derivation, exact `F || DH1 || DH2 || DH3 || DH4 || SS` ordering, signature failure, curve-prekey exhaustion, last-resort fallback, ML-KEM implicit rejection, adversary input isolation, classical impersonation, and reduced-ratchet outcomes. No stable byte-for-byte libsignal PQXDH transcript vector was found in the public repository search on 2026-09-11; the lab states that limit instead of presenting component tests as an end-to-end interoperability vector.

The Playwright gate builds before serving, drives every real UI state at desktop and 380 px, runs Axe WCAG 2.1 A/AA, asserts Axe's incomplete bucket, measures text and non-text contrast, checks reflow and keyboard-reachable scrollers, independently recomputes HKDF with Node's `crypto`, and exercises both negative claims.

### Verdict coverage

Reading the code is not evidence that a rendered outcome is real. Three of this
fleet's eight audited labs shipped a verdict that could not come out the other
way, and none was caught by reading. This lab's own `checksGreen` was a literal
until a66045f, and an auditor then found `stillReadable` in
`src/model/ratchet-step.ts` true by construction for the same reason.

So coverage here is derived from the rendered page, never from a list written by
hand:

- The Challenge panel is outside this walk. Its outcomes exist only after a student's program has run, and it has its own list of deliberate mistakes (`npm run test:challenge-mutations`).
- Every element that renders an outcome carries `data-verdict="<id>"`. There are
  eleven: `handshake-status`, `session-key-match`, `session-key-state`,
  `kdf-input-state`, `adversary-model`, `prekey-signature-abort`,
  `kem-tamper-abort`, `last-resort-reuse`, `impersonation`, `ratchet-heal`,
  `wire-secrecy`.
- Every element that renders a measurement carries `data-claim="<id>"`, with the
  machine value in `data-value`. There are six: `wire-kem-ct-bytes`,
  `wire-ad-bytes`, `wire-scanned-secret-bytes`, `wire-secret-bytes`,
  `ratchet-honest-updates`, `ratchet-model-updates`. A rendered
  number is a claim in exactly the way a rendered word is, and it is the easier
  one to leave unchecked, because a number does not look like a claim. Three of
  them were `1,568 B`, `1,632 B` and `0 B` written into the page template until
  this pass — and `0 B`, the strongest claim the exhibit makes, was a literal
  about nothing. `wire-scanned-secret-bytes` is the anti-vacuity figure: a search
  reporting "found none" is evidence only if the page also says how much it
  looked for. The two `ratchet-*-updates` counts replace the English words
  "Three" and "all three", which no oracle compared to the chain beside them —
  an auditor rendered *"Seven honest root updates completed"* over a four-root
  chain with every check green.
- `e2e/verdicts.spec.ts` asserts what each marker renders **and the state it
  paints**, together, through `expectVerdict` / `expectClaim`. The helper
  refuses a text-only claim: a mutation that flips the words while leaving
  `data-result="pass"` in place would otherwise be recorded as a kill, and the
  marker would go on claiming pass in every way a reader can see except the
  sentence.
- `e2e/verdict-mutations.json` records the mutations that kill them — a
  single-token edit to real source that forces the measured value the other way
  — and, per marker, the **test and the exact claim** that does the killing.
- That record is checked against what RAN, not against the spec's source text.
  `expectVerdict` / `expectClaim` append every `(test, marker, claim)` they
  execute to a run-scoped sink, and `e2e/global-teardown.ts` fails the run if any
  recorded kill is missing from it. The rule this replaces scanned
  `verdicts.spec.ts` for the substring `expectVerdict(page, '<id>'`, and across
  this lane auditors defeated that form three ways: **comment the call out** and
  the substring survives inside the comment; **rewrite the killing assertion**
  and let an unrelated call elsewhere in the file satisfy a file-granular rule;
  **keep the call but feed it values read off the page** in the same test. A
  mention is not an assertion — which is the defect the helper rule existed to
  close, one level down. Pinning the claim as well as the pair is what reaches
  the third: on an unmutated page a tautological argument is byte-identical to a
  correct one and no runtime rule can separate them, so it is caught the moment
  the page moves, which is the state the escape was built to survive.
- `e2e/drive-every-state.ts` is the denominator, not a test. It visits every
  option of every control that changes what renders — each control on its own,
  not the full cross-product — because a marker that appears only in a state the
  walk never reaches is outside the set the coverage rules judge. The table in
  that file lists every control and what it owes, and names the three controls
  deliberately skipped with the reason.
- `e2e/verdict-coverage.spec.ts` enumerates over that walk and fails on a
  rendered marker of **either** family that no mutation covers, on a mutation
  naming a marker the page never renders, on a covered id that no
  `expectVerdict` / `expectClaim` call asserts, on a mutation whose `find` no
  longer matches its file, and on any verdict word, verdict styling **or
  digit-plus-unit measurement** rendered outside a marker in a result region.
  Its last test injects a raw unmarked banner, a raw unmarked number and a bare
  unmarked state hook the way a careless builder would, and fails if the scanner
  stays quiet. `[data-outcome]` is in the styling selector because of a real one:
  `#comparison-panel` carried `data-outcome="pass" | "alarm"` outside every
  marker, so it could have painted the card pass while the verdict inside it said
  alarm. The card is keyed off the marker's own `data-result` now, and the
  attribute name stays in the selector so a replacement cannot arrive unmarked.

A kill counts only when the unmutated baseline passed in the same run, the
failure is that verdict's own assertion rather than a build error or a blank
page, and the server served the mutated code. All thirteen recorded mutations
were run that way, with `CI=1`; each failed the markers it claims to cover, on those
markers' own assertions, and no other per-marker test. Several also turn the
coverage walk red, which is expected rather than collateral damage: the walk
asserts the intermediate states it steps through, and `every recorded mutation
still applies to the source it names` necessarily fails while a mutation is
applied, because the `find` string it looks for is the line the mutation just
replaced.

Two limits this exhibit cannot exceed are recorded rather than papered over.
`wire-scanned-secret-bytes` sums each secret at its own width, but every secret
here is 32 B, so summing them and multiplying one width by six render the
identical `192 B` — `secrets.length * 32` would survive this suite, and the
source comment says so instead of claiming a mechanism the page cannot show. The
reduced ratchet is a fixed three-step model with no control that varies it, so
the four-root chain length is pinned by the oracle; what is now *derived* is the
count rendered beside it, which is the thing that was an English literal.

`verdict-gate` is a separate job so it is a separate check, and `deploy` and
`dependabot-auto-merge` both list it in `needs:`. `main` here carries no branch
protection, so it is not a *required* status check — `needs:` is what actually
holds, and it covers a direct push to `main`, which skips pull-request checks
entirely. Whether protection spreads beyond this fleet's three pilot labs is the
maintainer's call and is deliberately not changed from inside this lane. CI
blocks deployment unless every check passes.

Primary sources: [PQXDH Revision 3](https://signal.org/docs/specifications/pqxdh/), [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), and [Bhargavan et al., USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/bhargavan).

## Performance

All operations run on the main browser thread for inspectability. A handshake performs four X25519 agreements per party, one ML-KEM-1024 encapsulation and decapsulation, two HKDF derivations, and one AES-GCM round trip. This is intentionally a single-session teaching workload, not a throughput benchmark; JavaScript timing is not constant-time and must not be treated as side-channel evidence.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **PQXDH specification.** Ehren Kret, Rolfe Schmidt. The PQXDH Key Agreement Protocol. Revision 3, 2023-05-24. [Official specification](https://signal.org/docs/specifications/pqxdh/). Protocol reference; the lab separately documents its signature and KEM implementation choices.
- **Formal analysis of PQXDH.** Karthikeyan Bhargavan, Charlie Jacomme, Franziskus Kiefer, Rolfe Schmidt. Formal verification of the PQXDH Post-Quantum key agreement protocol for end-to-end secure messaging. USENIX Security Symposium, 2024. [USENIX Security 2024 paper](https://www.usenix.org/conference/usenixsecurity24/presentation/bhargavan). Specifies PQXDH formally and checks with ProVerif and CryptoVerif whether it keeps X3DH’s guarantees and resists harvest-now-decrypt-later attacks, the threat behind this lab’s curve-break model; it found flaws in the specification that were fixed with the designers in an updated version.
- **Forward-secrecy attacks on Signal’s ratchet and PQXDH setup.** Vincent Cheval, Charlie Jacomme, Jessica Richards. Automated Formal Analysis of Signal’s Double Ratchet: Attacks, Fixes and Security Proofs. IEEE Symposium on Security and Privacy (S&P), 2026. [doi:10.1109/sp63933.2026.00120](https://doi.org/10.1109/sp63933.2026.00120). Analyses the Double Ratchet, with partial results for its composition with PQXDH, and reports three attacks that weakened or broke forward secrecy, two of them in Signal’s implementation, all since fixed; this lab’s research update explains the two that touch the PQXDH initial message, including a replay in sessions that used the last-resort PQ prekey of the reuse exhibit.
- **Post-compromise security, defined.** Katriel Cohn-Gordon, Cas Cremers, Luke Garratt. On Post-Compromise Security. IEEE Computer Security Foundations Symposium (CSF), 2016. [doi:10.1109/csf.2016.19](https://doi.org/10.1109/csf.2016.19). Gives the first definitions of security for a party whose secrets have already been compromised and explains how it can and cannot be achieved; the reduced ratchet exhibit tests that healing, which a classical X25519 step gives against a classical observer but not against the curve-break model.
- **X25519 primitive.** A. Langley, M. Hamburg, S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). The function and encoding specification used by the handshake.
- **ML-KEM primitive.** National Institute of Standards and Technology (US). Module-lattice-based key-encapsulation mechanism standard. FIPS 203, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). The algorithm standard for the lab’s selected KEM instance.
- **HKDF primitive.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The extract-and-expand KDF used for the shared-secret derivation.
- **Ed25519 prekey signatures.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). The signature specification for this lab’s Ed25519 prekey checks. Its documented Ed25519 substitution for PQXDH Revision 3’s XEdDSA remains a teaching-model difference.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [X3DH Wire](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/)
- [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/)
- [KEM Trap](https://systemslibrarian.github.io/crypto-lab-kem-trap/)
- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [Harvest Vault](https://systemslibrarian.github.io/crypto-lab-harvest-vault/)
- [PQ TLS Handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
