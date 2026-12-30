# InsumerAPI attestation test vectors

Thirty vectors: twenty-eight attestations and two trust profiles, each paired with the result
a correct verifier must produce.

Eleven are whole API responses as of the day each was issued: 01 to 07, 18, 26, 28 and 29. 01 to 07 date from
2026-08-28, before post-quantum signing, and carry no `pqSig` or `pqKid`. What the signatures cover can be checked
here; that no unsigned member is missing is the issuer's statement. Three more, 12, 13 and 17, carry
issuer-signed bytes unaltered but are not whole responses: 12 and 13 lack `meta.creditsRemaining`,
which is unsigned, and 17 lacks that and holds only the `jwt` and `pqJwt` of its response. Earlier
revisions of this README described those three as saved exactly as returned; that was wrong, and
their signed bytes and verdicts are unchanged.

The other sixteen are derived from those fourteen. Fifteen of the sixteen carry a deliberate edit to the
signed bytes or to the labelling around them (08, 09, 10, 11, 14, 15, 19, 20, 21, 22, 23, 24, 25,
27 and 30), and the sixteenth, 16, carries vector 01's response unchanged and differs only in the verifier options it is
presented under. The derived cases are the point of the set: a corpus where everything passes
demonstrates very little, and the question a verifier has to answer correctly is which artifacts
it refuses.

```bash
npm ci          # installs exactly the pinned versions below, from the lockfile
node run.mjs
node run.mjs --offline      # the same thirty verdicts with no network request
node cases/run.mjs          # twenty extra cases, no network request (see "The extra cases")
shasum -a 256 -c SHA256SUMS # or sha256sum -c: checks the files against the list in this directory
node check-well-known.mjs   # optional: compares the discovery copy served at insumermodel.com
```

Use `npm ci`, not `npm install`. `npm install insumer-verify @noble/post-quantum` rewrites the
exact versions in `package.json` into caret ranges, which silently undoes the pinning this
directory depends on.

`run.mjs` exits 0 only if all thirty vectors are present and each produces exactly its stated expectation.
It takes the expectations from the files as they are; `SHA256SUMS` is what shows the files are unchanged.

## What a passing run establishes, and under which versions

`run.mjs` verifies with `insumer-verify`, the reference verifier published by the same issuer that
produced these artifacts. A 30/30 result is therefore the issuer's verifier agreeing with the
issuer's own stated expectations. It is not an independent confirmation, and it is not offered as
one. What the set gives a third party is everything needed to disagree: the bytes, the options, the
expected verdicts and the reasoning behind each are all published here, so an independent verifier
can be written against them and can contradict any of it.

The verdicts depend on the verifier version, so the versions the published verdicts were produced
under are pinned in `package.json` in this directory, with a lockfile:

| Package | Version |
|---|---|
| `insumer-verify` | 2.0.0 |
| `@noble/post-quantum` | 0.7.1 |

The Python package of the same name ([PyPI](https://pypi.org/project/insumer-verify/), 2.0.0, built in the same repository under `python/`) produced the same 30 verdicts from these files, and the same verdicts on the twenty extra cases, on 2026-12-30; its test suite runs vectors 01 to 27 offline against a saved copy of the JWKS, with `dilithium-py` in the role `@noble/post-quantum` plays here. Before 2.0.0 install it with `pip install "insumer-verify[pq]"`: a plain `pip install insumer-verify` of 1.x leaves `dilithium-py` out, and the same thirteen vectors listed below then stop matching, without an error. From 2.0.0 `dilithium-py` is a required dependency, as `@noble/post-quantum` is for the npm package. Two implementations in two languages agreeing on every vector is still the issuer agreeing with itself; the invitation to disagree stands.

`@noble/post-quantum` is what lets the verifier check the ML-DSA-65 signature. `insumer-verify` 2.0.0 does
not load without it. In 1.x, where it was optional, every post-quantum signature is reported as `unverifiable` without it, and thirteen vectors stop matching their expectations: 12, 13,
17, 18 and 26 to 29, whose post-quantum signatures should verify, and 14, 21, 24, 25 and 30, whose post-quantum signatures should be
refuted. The
other post-quantum cases are unaffected because they already expect something other than a verified or
refuted post-quantum signature. `insumer-verify` 2.0.0 installs the library as
a required dependency; it is pinned here as well so that its version is part of the record.

Earlier verifiers disagree with the stated expectations, which is the reason the versions are
pinned rather than a caveat on them: 1.8.0 reports the post-quantum signature on attestations but not on trust
profiles, and 1.8.0 and 1.8.1 accept the missing `kid` of vector 19 and report the mislabelled
post-quantum signature of vector 22 as verified. The kid rules those two vectors exercise arrived in 1.8.2.
Releases before 1.8.6 report the post-quantum signatures of vectors 24 and 25 as verified: they bound a `pqJwt`
to its `jwt` by `jti`, `exp` and `pass`, and the binding of the full claim set that those two
vectors exercise arrived in 1.8.6. Releases before 1.8.7 verify the attestation in vectors 26 and 27
and report nothing about the tokens beside it, so they have no `jwt` verdict to compare and call
vector 27 as sound as vector 26; the verdict on a whole `format: "jwt"` response arrived in 1.8.7.
Releases before 1.9.2 report vectors 11 and 19 differently: once the `kid` failed to select a key
they reported every check failed and the post-quantum signature unverifiable, whatever could still be computed.
From 1.9.2 each check reports its own result there: the condition hashes reproduce, freshness and
expiry report their own results, and the post-quantum signature is absent on 11 (none was transmitted) and
unverifiable on 19 (transmitted, with no preimage to rebuild it over). The expected blocks of 11
and 19 state the 1.9.2 verdicts.

The pin is the version the published verdicts were produced under, so this table is a record
rather than a recommendation. It moved from 1.8.7 to 1.9.2 on 2026-09-27, when the expected blocks
of vectors 11 and 19 were restated to the independent verdicts described above; before that it had
moved from 1.8.4 to 1.8.7 on 2026-09-20, when vectors 24 to 27 were added (24 and 25 need 1.8.6,
26 and 27 need 1.8.7). Vectors 28 to 30 were added on 2026-11-30 under the same 1.9.2 pin; 28 and 30
need 1.8.7 for their `jwt` verdict. The pin moved to 2.0.0 on 2026-12-30 with the extra cases, whose counts
verdict arrived in 1.11.0; the thirty verdicts are the same under it. 2.0.0 needs Node.js 20.19 or later. Vectors 01 to 10, 12 to 18 and 20 to 23 produce the same verdicts under
every release from 1.8.4 to 1.9.2, and under 2.0.0. 1.8.5 adds a 128-level bound on canonicalization depth
(`MAX_CANONICAL_DEPTH`); no vector here nests past 9, so none of them meets it.

## The key material these verdicts were produced against

Nineteen vectors, 11 to 22 plus 24 to 30, carry a `jwksUrl` and resolve their keys over the network when they run.
The other eleven verify against the public key built into `insumer-verify` and fetch nothing.

The signed bytes here are frozen; the key set they resolve against is not. `jwks-2026-09-18.json`
is the JWKS as served on 2026-09-18, saved byte for byte:

```
sha256  506d8ee2b056c65d4267237209b1802e3376bd5e3b08e988158bdacb9fc7a244
```

It carries five entries over two keys: `insumer-attest-v1`, `insumer-attest-v2` and
`insumer-trust-v2` on one P-256 key, then the two RFC 9964 `AKP` entries `insumer-attest-pq1` and
`insumer-trust-pq1` on one ML-DSA-65 key. Those are the keys every positive verdict in this set was
produced against. Two of the negative cases depend on the same snapshot in the opposite direction:
vector 11 names `insumer-attest-v9` and vector 15 names `insumer-attest-pq9`, neither of which
resolves to anything in it, so those two hold only for as long as no key by either name is
published. Vector 23 names `insumer-attest-v9` as well but fetches nothing, so it depends on the
key built into `insumer-verify` rather than on this snapshot.

Keys are never removed from the live JWKS (spec Section 4.2): a rotated key stays under its
original `kid`, so the vectors keep resolving against the live endpoint. This snapshot is still the
record of what they were checked against, and `node run.mjs --offline` reproduces the published
verdicts from it. In that mode the nineteen vectors that name a `jwksUrl` get the saved key set
instead, after its digest is checked, and any `fetch` call fails the run.

`SHA256SUMS` lists the thirty vectors, the twenty extra cases, the saved key set, both runners, `package.json` and the
lockfile. This README, `check-well-known.mjs` and the `envelope/` fixtures are outside it. `npm run sums` rewrites it, and
`check-well-known.mjs` reports a covered file that is missing from it or differs.

## What each vector contains

| Field | Meaning |
|---|---|
| `response` | The artifact as the verifier receives it. On the eleven whole responses it is the API response as of the day it was issued. On 12, 13 and 17 the signed bytes are as issued and unsigned members are missing (see the top of this file). On the fifteen edited derivations it is one of those with the single deliberate edit its row names. On 16 it is vector 01's response unchanged, since that vector varies the options rather than the bytes. |
| `recompute` | For each result: the canonical `evaluatedCondition` byte string, the claimed `conditionHash`, whether the hash reproduces from those bytes, and the chain anchor. |
| `options` | The verifier options this vector is evaluated under. Pinned per vector, because a verdict is a function of the input and the options together. |
| `expected` | The five verdicts a correct verifier must produce (signature, condition hashes, freshness, expiry, post-quantum signature) and a sixth, `jwt`, when the response carries tokens beside the attestation; the post-quantum signature's status (`verified`, `refuted`, `absent`, `unverifiable`), and where relevant the `pass` and per-result `met` values. A trust-profile vector has four verdicts (`insumer-verify` 1.10.0 and later also report a condition-hash verdict on the trust path) and an `expected.trust` block naming the summary counts and the checks that carry the not-evaluated marker. |

## The vectors

| # | Vector | Must produce |
|---|---|---|
| 01 | USDC on Ethereum mainnet, `gte 1`, met | all checks pass, `met: true` |
| 02 | USDC `gte 1000`, not met | all checks pass, `met: false` |
| 03 | DAI `gte 1`, an 18-decimal token | all checks pass, `met: true` |
| 04 | WETH `gte 1` | all checks pass, `met: true` |
| 05 | Two conditions, one met and one not | `pass: false`, `results[0].met: true` |
| 06 | USDC on Base, a second EVM chain | all checks pass, `met: true` |
| 07 | Native BTC on Bitcoin | all checks pass, `met: true` |
| 08 | 01 with the signed threshold rewritten | signature **and** hash fail |
| 09 | 01 with one character of the signature changed | signature fails, hash still passes |
| 10 | 01 with the claimed `conditionHash` replaced | signature **and** hash fail |
| 11 | 01 presented with a `kid` that resolves to no key | fails closed |
| 12 | A v2 attestation carrying the post-quantum signature (`pqSig`, `pqKid`) as issued | all checks pass, post-quantum signature `verified` |
| 13 | A v1 (frozen bare-JSON scheme) attestation carrying the same post-quantum signature | all checks pass, post-quantum signature `verified` |
| 14 | 12 with one byte of `pqSig` altered | classical checks pass, post-quantum signature `refuted`, artifact fails |
| 15 | 12 presented with a `pqKid` that resolves to no key, under a verifier that requires the post-quantum signature | post-quantum signature `unverifiable`, fails under the cutoff |
| 16 | 01, issued before post-quantum signing existed, under a verifier whose cutoff has passed | post-quantum signature `absent`, fails under the cutoff |
| 17 | The JWT envelope: the ES256 `jwt` with its ML-DSA-65 sibling `pqJwt` | all checks pass, post-quantum signature `verified` |
| 18 | A trust profile from `POST /v1/trust` with only the EVM wallet supplied, six checks carrying the not-evaluated marker | all checks pass, post-quantum signature `verified`, unevaluated checks are not failures |
| 19 | 13 with its `kid` removed | fails closed, post-quantum signature `unverifiable` |
| 20 | 01 presented under `insumer-trust-v2`, the kid that signs trust profiles | signature fails, hash still passes |
| 21 | 18 presented under `insumer-attest-v2`, the kid that signs attestations | signature fails, post-quantum signature `refuted` |
| 22 | 12 with its `pqKid` changed to `insumer-trust-pq1`, the post-quantum kid for trust profiles | classical checks pass, post-quantum signature `unverifiable`, not refused |
| 23 | 01 with an unknown `kid`, to a verifier given no JWKS URL | signature fails, hash still passes, never falls back to a key at hand |
| 24 | 17 with the `sub` claim inside `jwt` changed, the `pqJwt` beside it untouched | signature fails, hash still passes, post-quantum signature `refuted` |
| 25 | 17 with `results[0].met` inverted inside `jwt`, the `pqJwt` beside it untouched | signature fails, hash still passes, post-quantum signature `refuted` |
| 26 | A whole `format: "jwt"` response as issued: the attestation with its ES256 and post-quantum signatures, and the `jwt` and `pqJwt` beside it | all checks pass, post-quantum signature `verified`, `checks.jwt` passes |
| 27 | 26 with the `sub` claim inside `data.jwt` changed, everything else untouched | the attestation and its post-quantum signature still verify, `checks.jwt` fails, artifact fails |
| 28 | Balance, NFT holding and Farcaster ID in one whole `format: "jwt"` response, two met and one not | all checks pass, post-quantum signature `verified`, `checks.jwt` passes, `pass: false` |
| 29 | A Farcaster ID condition, met | all checks pass, post-quantum signature `verified`, `met: true` |
| 30 | 28 with the NFT result inverted inside `data.attestation`, everything else untouched | signature fails, hashes still pass, post-quantum signature `refuted`, `checks.jwt` fails |

## Which of them a verifier must refuse

Every vector here expects `expiry: false`, because every published vector is past its freshness
window, so that verdict does not separate them; the section below explains why it is expected. The
fifteen a correct verifier must refuse are the ones carrying at least one expected `false` in
`checks` other than `expiry`:

```
08  09  10  11  14  15  16  19  20  21  23  24  25  27  30
```

Within those fifteen, 14, 15 and 16 fail only at `checks.pq`, 27 fails only at `checks.jwt`, 21, 24
and 25 fail at both the classical and the post-quantum layer, 30 fails at both of those and at
`checks.jwt`, and 08, 09, 10, 11, 19, 20 and 23 fail at the classical layer alone. Vector 22 is not among them: outside `expiry` it carries no
expected `false`, and its post-quantum signature reports `unverifiable`, which is reported without refusing the
artifact.

The predicate excludes `attestation.pass` deliberately. A signed `false` there is a verdict about
the wallet, not a verification failure. Vectors 02, 05 and 28 expect `pass: false` and are fully valid
artifacts, correctly signed and correctly reporting that a condition was not met.

Three of the derived cases are chosen to be hard to pass by accident:

- **09** breaks the signature without touching the condition, so a verifier that collapses
  signature failure and hash integrity into one boolean gets the hash answer wrong.
- **10** is the inverse of 08: the hash is inside the signed payload, so editing the claimed
  hash breaks the signature too.
- **11** must fail rather than fall back to another key in the JWKS. A verifier that selects
  the first key when the `kid` matches nothing will happily check an unknown or forged `kid`
  against whichever key is listed first. `insumer-verify` has refused this from 1.7.0 onward.
  The refusal is the signature verdict's alone: the condition hashes still reproduce, freshness
  and expiry report their own results, and the post-quantum signature is absent, since none was transmitted.

Vectors 24 and 25 are about what a `pqJwt` vouches for. In the JWT format the post-quantum signature is a
second compact JWS carrying the same claims as `jwt`, and a verifier binds the two by the full
claim set: the same member names, and for every member a deeply equal value. Both vectors take
the genuine pair of vector 17, edit one claim inside `jwt`, and leave the ES256 signature segment
and the whole `pqJwt` byte-identical to vector 17:

- **24** changes `sub`, the wallet the attestation is about.
- **25** inverts `results[0].met` and leaves `pass`, `jti`, `exp` and `sub` alone, so a verifier
  that compares a handful of top-level claims sees nothing different.

On both, the ES256 signature fails, which is the edit being caught at the classical layer. The
post-quantum verdict is the point: the `pqJwt` still verifies under its own key, since nothing in
it was touched, and it must be reported `refuted` all the same, because it did not sign the
claims the `jwt` beside it now carries. A post-quantum signature is worth having only if its verdict stays
right when the classical one cannot be relied on, and a relying party reads `sub` and `results`
from the `jwt`. Comparison is by parsed value, never by bytes: two serializers may order members
differently, and a genuine pair must not be refused for that.

Vectors 26 and 27 are about the response a caller actually holds. Vector 17 carries the two tokens
alone, but the API returns them beside the attestation, in one object, and that object is what gets
handed to a verifier. The signed attestation does not in general name the wallet (only
`erc8004_agent` and `erc7710_delegation` results carry it, in `evaluatedCondition`); the `jwt` does,
in `sub`. So a verifier that checks the attestation and stops has said nothing about the one place
the wallet is read from. **26** is that whole response as issued, and every verdict passes,
`checks.jwt` among them. **27** changes `sub` inside `data.jwt` and nothing else: the attestation
and its post-quantum signature still verify, since neither was touched, and the response is refused at
`checks.jwt`. The tokens are also bound to the attestation beside them (`jti`, `pass`, `results` and
`exp` must equal its `id`, `pass`, `results` and `expiresAt`), so a genuine token pair lifted from
another attestation is refused as well.

Vectors 28 to 30 cover condition kinds other than a token balance. Before them every attestation
here was a `token_balance`. **28** answers three conditions in one attestation, on two chains: a
`token_balance`, an `nft_ownership` and a `farcaster_id`. **29** is a `farcaster_id` that is met, for an
address that holds one. **30** is 28 with the NFT result inverted inside `data.attestation`: the condition
hashes still reproduce, because they cover the evaluated conditions and not the verdicts, and the
signature, the post-quantum signature and the binding to the tokens all fail.

Vectors 19 to 23 are about what a `kid` is allowed to do. A `kid` selects a key, a signing
scheme, and an artifact type, and a verifier has to honour all three:

- **19** has no `kid` at all. Nothing selects a key or a scheme, so the signature cannot be
  verified; the condition hashes still reproduce, and the post-quantum signature it carries is unverifiable,
  since with no `kid` there is no preimage to rebuild it over. It
  is derived from the v1-signed vector 13 because that is the case a fallback accepts: a
  verifier that defaults to the frozen bare-JSON scheme and to whatever key is at hand reports
  it valid. `insumer-verify` 1.8.0 and 1.8.1 did; 1.8.2 and later refuse it.
- **20** and **21** are the same mislabelling in both directions: an attestation under the
  trust kid, and a trust profile under the attestation kid. Both kids resolve, and to the same
  EC key, so a verifier that resolves the key and stops there verifies nothing wrong. A kid
  is bound to its artifact type, and the binding is what refuses these. On 21 the post-quantum
  signature reads `refuted` as well: it signs the exact classical preimage the classical kid
  selects, so once the kid is rewritten there is no correct preimage to rebuild it over.
- **22** rewrites the `pqKid` to the other artifact's post-quantum kid. The classical checks are
  untouched and pass. The post-quantum kid resolves but names the wrong artifact type, so the
  post-quantum signature is `unverifiable`: a mislabelled post-quantum signature is evidence of nothing, and it is never
  re-interpreted under the kid the verifier expected. Its options pin `pqRequiredFrom: null`, so
  that is reported and not refused; under a cutoff that has passed it fails, as vector 15 does.
- **23** is vector 11 without the JWKS fetch. On 11 the verifier is given a JWKS, fetches it and
  finds no key for the `kid`; on 23 it was given no JWKS URL, so it never fetches and holds only
  its built-in key, which the `kid` does not name. Both report the signature as could-not-verify,
  with reasons that differ, and both complete the hash, freshness and expiry checks, which do not
  depend on key resolution, and report the post-quantum signature absent. (Before `insumer-verify` 1.9.2, vector
  11 was published with every check failed once the `kid` failed to resolve; the two now publish
  the same verdicts from the same signed bytes.) On 23 the verifier holds
  a built-in key; the `kid` names no key it knows. It must still fail, and it must fail as
  could-not-verify rather than as forged: nothing about the signature has been shown wrong, the
  verifier simply has no key or scheme it is entitled to check it under. On the classical
  checks that distinction lives in the verdict's `reason`, since they report a boolean and a
  reason rather than a status.

Vector 18 is the one trust profile issued as-is. It was requested with only the EVM wallet, so
the six institutional-stablecoin checks that need a Solana, XRPL, Stellar or Sui wallet carry
the not-evaluated marker: `evaluated: false`, `reason: wallet_not_provided`, `requires` naming
the request parameter, `met: false` and no chain anchor. They are counted in
`notEvaluatedCount` on the dimension and `totalNotEvaluated` in the summary, never in the pass
or fail counts. An unevaluated check is not a failure; it is a check the issuer states, inside
the signed profile, that it did not run. The runner asserts the counts add up and that every
marker check has the marker's shape, alongside the four signature verdicts. Vector 21 is the
same profile mislabelled.

## Two things that will look wrong and are not

**Every vector fails the expiry check.** An attestation or trust profile carries a 30-minute
freshness window, so any published vector is past it. That is not a defect in the vector and it is not a
statement that the verdict is wrong. The attestation says *this wallet met this condition at
this block*, and that remains true permanently. The expiry timestamp is a freshness policy for
access decisions: after it passes you should not open a door on this attestation, but the
verdict it records does not become false. The expected results state `expiry: false`
explicitly for that reason, so each vector still matches exactly rather than being hedged.

Because `insumer-verify` derives its top-level `valid` as the AND of all its checks, `valid`
is `false` for every vector here. The per-check breakdown is what these vectors assert.

**Vector 02 is a `false` and it is correct.** A signed `false` is a verdict, not an error.
Thresholds are in token/display units, so `1000` means 1000 USDC rather than 1000 of its
smallest unit.

## What these prove, and what they do not

They prove the issuer half: that the issuer hashed and signed exactly the predicate it says it
evaluated, that the result is bound to a named point in chain history, and that corrupting any
part of it is detectable offline against a public key.

They do not re-run the chain read. That is the verifying party's own work, and it should be:
every EVM vector carries the anchored block and the evaluated predicate, which, with
the wallet, are the inputs needed to repeat the underlying state read against any node and compare. The wallet is
the `sub` claim of a JWT that verifies, and otherwise the address given under Wallets below (the `sub` in the `jwt`
of 24 and 27 is the edited value; the read there was for vitalik.eth). A `farcaster_id`
predicate names no contract: the read is `idOf(address)` on the Farcaster IdRegistry on Optimism,
`0x00000000Fc6c5F01Fc30151999387Bb99A9f489b`. That read goes
against public chain state rather than against anything the issuer holds, which is what makes
these signals recomputable rather than merely signed. This applies to the EVM vectors, whose
anchor names the state that was read. Vector 07 is a different kind: its Bitcoin anchor is a
tip marker (see "Anchors differ by chain" below).

The issuer states that the attestation verdicts in this set were re-derived from chain state before
publication; the notes of 28 and 29 name the calls. The EVM verdicts
were read at the anchored block rather than at the chain tip. For vector 07 the anchor's block
hash was also checked against the block at that height. That re-derivation is an issuer statement about how
these were produced rather than something this corpus lets you check; what the corpus does let
you check is the signature, the condition hash and the anchor, and together with the wallet and
the registry named above it carries the inputs needed to repeat the state read yourself.

Two things follow that a checker should expect. Balances at these addresses change after the
anchor, so a reading taken today will not match the anchored block. And repeating the reads
behind the EVM vectors needs archive access, because those blocks have passed out of the
state-retention window an ordinary EVM endpoint serves. Vector 07 has no read at an anchored
block to repeat: its anchor marks the Bitcoin tip seen when the balance was read, and Bitcoin
history stays available from any full node. Neither affects a vector: verifying one is a
signature check, a hash recomputation and a timestamp comparison, none of which touch the chain.

## Anchors differ by chain

Every attestation vector except 07 anchors on `blockNumber` with `blockTimestamp`. Vector 07 anchors on
`blockHeight` with `blockHash`, and its `chainId` is the string `"bitcoin"` rather than a
number. A verifier that assumes `blockNumber` finds no anchor on vector 07. The other
families carry their own fields: `slot` on Solana, `ledgerIndex` with `ledgerHash` on XRPL
and on Stellar, `blockHeight` on Tron, `checkpointSequence` on Sui.

The anchors are of three kinds, and a verifier should read each for what it is:

- **Names the state read.** The EVM `blockNumber` and the XRPL `ledgerIndex`. The condition
  was evaluated at that block or ledger, so the read can be repeated there.
- **A floor.** The Solana `slot`. The state read is at least as recent as that slot.
- **A tip marker.** The Bitcoin and Tron `blockHeight`, the Stellar `ledgerIndex` and the Sui
  `checkpointSequence`. Each records the chain tip seen when the balance was read. It places
  the result in time and does not name the state that was read.

The six marker checks on vectors 18 and 21 carry no
anchor at all, because no chain was read for them; a freshness check skips them.

Every vector except 13 and 19 is signed under the v2 scheme, though for different reasons in the
two exceptions: 13 is genuinely v1-signed, while 19 has had its `kid` removed and so selects no
scheme at all. The rest are v2: attestations under
`insumer-attest-v2`, and the trust profiles under `insumer-trust-v2`, whose preimage is the
tag `insumer.trust.v2`, a newline, and the canonical JSON of the whole trust object with
`expiresAt` inside it. Vector 13 is signed under the v1 scheme (the frozen bare-JSON preimage
under `insumer-attest-v1`) and carries the same post-quantum signature, because keys issued before the v2
rollout still sign v1 and remain verifiable unchanged; that is a live path rather than a
historical one. A verifier that implements only v2 passes every other vector here and fails
vector 13, which the specification requires it to select by `kid`.

Sixteen vectors carry a post-quantum signature: 12, 13, 14, 15, 17, 18, 19, 21, 22 and 24 to 30. The rest
exercise the post-quantum rules without carrying one, reporting `absent`. Its verdict is reported separately from the classical checks (spec
Section 12, Check 6): `refuted` always fails the artifact; `absent` and
`unverifiable` fail from a cutoff judged by the verifier's clock, never by a timestamp inside
the artifact. For a live access decision the specification says a verifier SHOULD require the
post-quantum signature, with a RECOMMENDED cutoff of 2026-09-01T00:00:00Z, and
`insumer-verify` 2.0.0 does so by default. A vector whose verdict depends on the cutoff states it in
its `options`: the fifteen whose post-quantum signature is absent or unverifiable and whose
expected verdict passes it (01 to 11, 19, 20, 22 and 23) pin `pqRequiredFrom: null`, added on
2026-12-09, which means no cutoff. The verdicts are unchanged, and 1.9.2 reads `null`
as no cutoff too.

## Wallets

The Ethereum, Base and Optimism vectors use `0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045` (vitalik.eth), the
address used throughout the InsumerAPI examples, except 29, which uses
`0xadd746be46ff36f10c81d6e3ba282537f4c68077`, an address with a registered Farcaster ID at the anchored block. The Bitcoin vector uses the genesis address
`1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`. The first and the third held real balances when read, and all three addresses are public, so
the vectors disclose nothing that was not already public. The trust vectors profile
`0xAd982CB19aCCa2923Df8F687C0614a7700255a23`, a public Ethereum address; a trust profile
carries booleans and counts, never balances.

## The extra cases

`cases/` holds twenty more artifacts, m01 to m20. Each is one of the thirty vectors with one edit, or with none and
a stated time, so none of them needed a signing key. They are kept apart from the thirty, which are unchanged.

They were designed by Toshikatsu ([@ogasurfproject-jpg](https://github.com/ogasurfproject-jpg), Horizon Shield), who wrote
[a reader](https://github.com/ogasurfproject-jpg/tsunagi/tree/96c3112b937b10ad64a26c20a21d89007d57ad2c/tools/state_attestation_reader)
from the specification and reports not having opened or run `insumer-verify`. It gave the expected verdicts on all thirty vectors.
Toshikatsu then broke that reader in 42 places, one at a time. The thirty vectors notice nineteen of the wrong readers.
These cases catch fifteen more; the other eight pass both sets. The case names are Toshikatsu's; the files here were rebuilt from the published definitions (MIT) with our own code.

| Cases | What they exercise |
|---|---|
| m01, m05, m11 | the signature and the `kid` of `pqJwt`, alone and beside an attestation |
| m02, m03, m04 | a claim that only one of `jwt` and `pqJwt` has, and `true` against `1` |
| m06 | a `pqSig` whose `pqKid` is missing: `unverifiable`, not `absent` |
| m07, m08, m09 | `passCount` and `failCount` recounted from the signed results; m09 is a control |
| m10, m12 to m15 | a `jwt` bound to the attestation beside it: a genuine pair from another attestation (m10), then `exp`, `pass`, `jti` and `kid` one at a time |
| m16, m17 | expiry at a stated time, and an `expiresAt` moved after signing; m16 is a control |
| m18, m19 | a maximum age of 120 seconds for a live decision; m18 is a control |
| m20 | a second encoding of the same ML-DSA-65 hints, which FIPS 204 refuses |

Each file has the fields of a vector, except `note` and `recompute`, and three more: `derivedFrom`, `specification` (the section that
decides it) and `verifierTime`, the time at which the verifier is to read the case. `insumer-verify` has no option for the time, so
`cases/run.mjs` sets the clock it sees. `expected.valid` is the verifier's overall answer. Every case pins
`pqRequiredFrom: null`, so an absent post-quantum signature does not fail one.

The discovery copy at insumermodel.com holds the thirty vectors only.

## The envelope fixtures

`envelope/` holds eight fixtures for the multi-attestation envelope in `MULTI-ATTESTATION-SPEC.md`.
Those test composition, whether one bad entry changes another entry's verdict, rather than
whether a single attestation is genuine.

`check-well-known.mjs` compares this directory against the discovery copy served at
`insumermodel.com/.well-known/state-attestation-test-vectors.json`, field by field on everything
signed, so the two cannot drift apart unnoticed. This directory is the authority if they ever do.

## Regenerating

These are frozen artifacts, not a live test suite. To produce a fresh equivalent, call
`POST /v1/attest` with the same conditions (or `POST /v1/trust` with the wallet alone, for the
trust vectors) and a key of your own, and keep the response verbatim. The endpoint is open: a call with no API key returns a 402 carrying an x402 offer,
and there is a free key path that takes an email.
