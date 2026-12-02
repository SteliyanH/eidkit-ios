# Writing a card profile

**Status:** binding on `eidkit-ios` and `eidkit-android`. This file is a SHARED
ARTEFACT and is byte-identical in both repositories, like
`Schema/card-profile.schema.json` and the two profile files it describes. Its
SHA-256 is pinned by `SharedArtefactParityTest`, so an edit on one platform only
fails the other platform's build and names the file.

---

## The one rule that outranks everything else in this document

**A card profile is CARD KNOWLEDGE. It belongs in the consuming application's own
repository, and it must never be committed to this one.**

Not as a file, not as a test fixture, not as an example in a comment, not in a
commit message, and not in any spelling — not hexadecimal, not decimal, not
spaced, not split across lines, not wrapped in a byte constructor. A library that
carries one card's identifiers is a library that has published that card's
internal layout, and it stops being card-agnostic the moment it does.

The constants gate in each repository enforces this by forbidding the SHAPE
rather than a list of values, which is why it catches the identifiers of a card
nobody wrote a rule for. If you paste a real profile into either repository —
even into a scratch file you have not committed, because the gate scans untracked
files too — the gate will name it. **That is the gate working. It is not an
obstacle to route around, and the way to satisfy it is to delete the value, never
to add an allowlist entry claiming a real value is an invented one.**

Everything in this document, and every value in the template beside it,
is INVENTED. None of it corresponds to any card. Several of the example values
spell English words in hexadecimal, and that is deliberate: it is how a reviewer
can tell at a glance that they were made up.

---

## The template this library ships

`template-profile.json` is a **complete worked example in which every value is
invented**. It shows all four selection modes in use, a file group, three
credentials, both key slots, a wildcard status word and a card-specific one, and
full step lists for the five operations the library looks for. It is what
`CardProfileLoader.template()` returns and it is the thing to copy.

It used to be nine sections with six of them `{}`. That version proved the loader
accepted a profile and taught nothing; somebody holding an undocumented card
learned from it only that a profile has nine sections.

**It is the thing to COPY, not the thing to RUN.** It describes no card, so
running it against one produces a file that is not there. The empty version was
harmless because it could not act at all; this one can, so the property that
replaces its inertness is that **it names itself**:

```
card.id == CardProfileLoader.templateCardIdentifier   // the literal string "template"
```

**Check that at start-up and refuse it.** One line, and it turns "we forgot to
ship our own profile" into a launch-time failure instead of a card held against a
phone while commands built from invented identifiers are sent to it. The library
does not enforce it, for the same reason it does not enforce anything else about
a profile: the profile is the host's.

`CardProfile.isTemplate` is a DIFFERENT question and is **false** for this file.
It asks "does this profile describe nothing?", which is what a profile still
being written looks like. While the shipped template was empty the two questions
had the same answer, and that is the only reason one property used to serve both.

Where the files live:

| | `eidkit-ios` | `eidkit-android` |
|---|---|---|
| Schema | `Schema/card-profile.schema.json` | `Schema/card-profile.schema.json` |
| Template | `Sources/EIDKit/Resources/template-profile.json` | `eidkit-core/src/main/resources/io/github/steliyanh/eidkit/template-profile.json` |
| This document | `docs/CARD-PROFILE.md` | `docs/CARD-PROFILE.md` |

All three are SHARED ARTEFACTS, byte-identical across the two repositories and
pinned by SHA-256 in `SharedArtefactParityTest`. Editing one on one platform only
fails the other platform's build and names the file.

---

## Where the explanation lives, and why it is in two places

JSON has no comments, so an annotated JSON file is a contradiction in terms. The
explanation therefore travels two ways, with a division of labour rather than a
duplication:

* **The schema carries a `description` on every field.** That is where "what is
  this field, where does its value come from, is it optional, and what happens if
  it is wrong" lives. A description is ATTACHED TO THE FIELD, so it cannot drift
  away from what it describes, and any editor with schema support shows it while
  the profile is being written — which is the moment it is wanted.
* **This document carries everything a per-field string structurally cannot.**
  The selection-mode table spans four fields and a clause citation. The operation
  contract is a relationship between the profile, the library's five named
  methods and the operation context. The prohibition above is about the
  repository, not about any field. None of those has a single field to hang off,
  and a four-row table crammed into one JSON string is unreadable.

Neither is the "real" one. If they disagree, that is a bug in this repository.

---

## Where a value comes from — the only three answers

Every card-specific value in a profile has exactly one of three provenances, and
knowing which one you are dealing with is most of the work:

1. **The issuer's specification.** The best case. Somebody has written down which
   identifier holds what. Cite it in your own repository beside the profile.
2. **The card itself.** A few things are readable: the security parameters the
   card publishes are read at runtime by the library and never appear in a
   profile at all.
3. **Observation.** You sent commands and recorded which ones the card answered.
   This is legitimate and it is how most undocumented cards are worked out, but a
   value obtained this way is a GUESS UNTIL IT IS CONFIRMED, and the failure mode
   of a wrong guess is usually not an error — see the selection modes below.

**Nothing in a profile is ever guessed by the library.** There is no probing, no
fallback identifier and no "try the usual one". A profile says what it says.

---

## The sections, field by field

Every one of the nine top-level keys must be PRESENT. Six of them — `files`,
`fileGroups`, `credentials`, `keys`, `statusWords` and `operations` — may be
empty objects, so a profile that describes nothing still loads.

**The template this document explains is not that profile.** An empty template
used to ship, and its inertness was the safety property: a host that forgot to
supply its own profile got a named missing operation at the call site. The
shipped template is a complete worked example and it CAN act, so the property
that replaces that inertness is that it names itself — `card.id` is the literal
string `template` — and a host is expected to refuse it at start-up.

### `schemaVersion` — required

The contract between this profile and the library. The library declares which
major versions it implements and refuses anything else **at load**, before any
other field is interpreted, so a profile written against a future schema is never
read under this build's assumptions about what its fields mean.

Its SHAPE is a dotted string, and this format states the rule for those in one
place: "The grammar of a dotted name", below. Both loaders check it there and
neither restates it.

*Wrong value:* a named load failure naming both versions. Never a silent parse.

### `profileVersion` — required

Your revision of this card description. Versioned independently of the library
and of the schema; the library does not read it beyond checking its shape. Move
it whenever you change anything, so a support report can name it.

### `card.id`, `card.name` — both required

An identifier and a human-readable name for the card this profile describes. The
library uses neither for anything except diagnostics. `card.id` is what a host
should log when it needs to say which profile was loaded.

### `files` — required, may be empty

A map of YOUR OWN NAMES to the files on the card. The names are yours: steps
refer to files by these names, never by identifier, so an identifier appears in a
profile exactly once and changing it changes every step at the same time.

Each entry has:

* **`select`** — required. One of four modes. See the table below; this is the
  field most likely to be wrong and least likely to say so.
* **`id`** — required for `FID` and `DF`, optional for `MF`, unused by `PATH`.
  The file or directory identifier, hexadecimal, two characters per byte. Card
  knowledge. A wrong one comes back as a file that is not there, which the
  library raises as `fileNotFound` — a clean failure, which makes this the
  friendly kind of mistake.
* **`path`** — required for `PATH`, unused otherwise. The identifiers of each
  directory on the way down from the master file, concatenated, ending with the
  file itself. Card knowledge. Same encoding rule: two characters per byte, so a
  path four bytes long is eight characters.
* **`under`** — optional. The name of another file in this same section that must
  be selected first, every time this one is. Use it where the card requires a
  parent to be current before a child can be named. A name nothing defines is a
  load failure, not a runtime surprise.

### `fileGroups` — required, may be empty

Ordered groups of file names, for things that are read as a set — a certificate
chain is the reason this exists. A `readBinary` step naming a GROUP reads every
member in the order written and stores the results as a LIST, never as one
concatenated blob: the caller should not have to re-split what the profile had
already separated. Every member must name an entry in `files`.

### `credentials` — required, may be empty

The passwords the card accepts. Each entry has:

* **`type`** — required. Schema version 1 models PACE passwords only.
* **`keyRef`** — required. The card's password reference, hexadecimal, one byte.
  Card knowledge, and the reason this section exists rather than a constant in
  the library.
* **`length`** — optional. The expected length in characters, where the card
  fixes one. It is checked BEFORE the value is sent, so a password of the wrong
  length costs no retry counter. Omit it where the card accepts a range.

**The NAME of a credential is part of the contract with the library's four
convenience methods.** A `pace` step reads its password out of the operation
context under THE CREDENTIAL'S OWN NAME, and the convenience methods write theirs
under fixed names — `can`, `pin` and `puk`. A profile whose credentials are
called something else still works through `EIDReader.run`, where the caller fills
the context itself, but its `pace` step will find nothing when driven by
`signChallenge`, `changePin`, `unblockCard` or `readCertificateChain`. **Neither
platform enforces this**, which is exactly why the template names its
three credentials `can`, `pin` and `puk`: it is the naming that works.

### `keys` — required, may be empty

Named key slots. Each entry may declare an `rsa` slot, an `ec` slot, or both, and
each slot carries a reference, one byte, and an expected signature length.

**Write `"signatureLength": "auto"` unless you have a reason not to.** The length
is then read, at the step that uses it, from the public key of the certificate
the operation has already read into `certificate`: the modulus for RSA, twice
the curve order for EC. A number is a guess about the card's key size, and a
wrong guess fails signing — on the first real card this library met, the profile
asked for more octets than the card's key produces, and the card answered with a
warning instead of a signature. `"auto"` refuses, rather than
guesses, when no certificate has been read yet or when its key is not the type
the caller asked to sign with. A fixed positive integer still works, for a card
whose operation signs before it reads a certificate.

**Which slot is used is chosen by the CALLER, through the `keyType` argument, and
never by the library.** Both predecessor implementations put the reference byte
in an enumeration's raw value and then hard-coded one of the two at every call
site, so a card shipping elliptic-curve keys failed with no diagnosis. Asking for
a type this profile does not declare is a named failure.

### `statusWords` — required, may be empty

Card-specific meanings for status words. A key is four characters — hexadecimal
digits, or `?` as a wildcard nibble, which is how a retry counter carried in the
low nibble is matched without writing sixteen entries. A value names one of the
library's typed errors, or `custom` with a name of your own, which reaches the
host as a profile-defined error carrying that name and the status word.

An entry here **overrides the library's generic table for the same pattern**.
This is the mechanism by which a card that reads a standard status word more
narrowly than the standard does can say so, without the library learning anything
about that card.

### `operations` — required, may be empty

Named step lists. See the operation contract below.

---

## The four selection modes, and the parameters each one sends

The schema can say that `select` is one of four names. It cannot say what each
name makes the library send, because that is a property of the library's SELECT
and not of a profile. It is written out here instead.

**This is the field to get right first.** A wrong identifier is answered by the
card with a clean "no such file". **A wrong MODE is not.** It produces a
perfectly well formed command that asks the card for something else, and the read
that follows returns the wrong octets, or none, with no error anywhere.

spec-cite ISO/IEC 7816-4 §11.2.2 SELECT — the P1/P2 selection controls, and
§5.3.1.1 for the reserved master file identifier, both from the standard's own
tables. Nothing below is card knowledge.

| `select` | P1 | P2 | Data field | Use it when |
|---|---|---|---|---|
| `MF` | `00` | `0C` | `id` if given, otherwise the reserved master file identifier | Returning to the root before a path |
| `FID` | `08` | `00` | `id` | Naming one file by its identifier |
| `PATH` | `08` | `00` | `path` | Naming a file by the route to it from the root |
| `DF` | `00` | `00` | `id` | Selecting a directory or application |

Two things in that table are worth reading twice.

* **`FID` and `PATH` send the SAME parameters.** They differ only in which field
  supplies the data, and the card cannot tell them apart. Getting these two
  confused is therefore invisible at the protocol level; the only symptom is the
  wrong file.
* **`MF` does not send an empty data field.** The bare "select the master file
  with nothing in the body" form returns success on some cards without actually
  selecting anything, so the reserved identifier is sent explicitly.

---

## The step vocabulary — eight kinds, and what the library does with each

Nothing further will be added. **There is no expression language and there will
not be one.** Every addition that would need the interpreter to grow a loop, an
arithmetic operator or a branch belongs in code, behind a `native` step. That is
the line every project that tried to build a general smart-card configuration
language eventually failed to hold.

| `op` | Required fields | What the library does |
|---|---|---|
| `select` | `file` | Sends SELECT for that file, in the mode the file declares, selecting its `under` parent first if it has one. |
| `readBinary` | `file`, `into` | Selects the file — or every member of the group, in order — reads it, and stores the octets in the context under `into`. |
| `mse` | `p1`, `p2`, `keyRef` | Sends MANAGE SECURITY ENVIRONMENT with the resolved reference wrapped in the control-reference data object the standard defines. **The library cannot say whether this writes**: the mode is chosen by `p1`, which you supply. |
| `generalAuthenticate` | `data` | Sends GENERAL AUTHENTICATE with the resolved data, and stores the answer under `into` if one is named. Rarely written by hand: the PACE ceremony sends its own. |
| `verify` | `credential` | Sends VERIFY with that credential's reference, and the value the context holds under the credential's own name. |
| `changeReferenceData` | `p1`, `p2`, `data` | Sends CHANGE REFERENCE DATA. **This is the only kind the library KNOWS writes**, whatever parameters it is given. It is not the only kind a pre-write check stands in front of — see below. |
| `pso` | `p1`, `p2`, `data` | Sends PERFORM SECURITY OPERATION and stores the answer under `into` if one is named. This is how a signature is obtained. **The library cannot say whether this writes, and cannot say what it computes**: `p1` and `p2` name the operation and they are yours. |
| `native` | `native` | Runs code registered under that name. The library registers three: `parseCardAccess`, `pace` and `hashChallenge`. |

Optional on any step: `into`, `wholeFile`, `le`, `expectSw`, `onSw`.

* **`wholeFile`** asks for the file in one extended-length command instead of in
  chunks. Use it where the transport advertises extended length and the card
  honours it; leave it off and the library reads in chunks and backs off if the
  card complains about the length.
* **`le`** is the expected response length. It may be a literal or a reference —
  the template resolves it from the declared signature length, so the
  profile states that number once.
* **`expectSw`** lists status words this step treats as SUCCESS in addition to
  the standard success word.
* **`onSw`** gives status words a meaning for THIS STEP ONLY.

**The precedence is three deep and it matters:** a step's `onSw` is consulted
first, then the profile-wide `statusWords`, then the library's generic table.
That order is what lets one status word mean one thing everywhere on a card and
something else in a single step, which is a real situation and not a hypothetical
one.

---

## Values and references

A field that takes a value accepts either a LITERAL or a REFERENCE.

* A **literal** is a hexadecimal string, two characters per byte, or a plain
  integer.
* A **reference** is `$` followed by a name, optionally dotted. Four dotted forms
  read the profile itself — a key slot's reference, a key slot's signature
  length, a credential's reference and a credential's length. Every other name
  reads the operation context: the inputs the caller supplied and the outputs
  earlier steps stored under their `into` names.

A reference is a NAME LOOKUP and nothing more. There is no arithmetic, no
concatenation and no conditional. A name that resolves to nothing is a named
failure that says which name failed.

### The grammar of a dotted name

**THIS IS THE ONE STATEMENT OF THE GRAMMAR, AND IT COVERS BOTH OF THE DOTTED
STRINGS THIS FORMAT HAS.** Both platforms' loader and both platforms' step
interpreter cite this section by name, and none of them states it again. There
is ONE rule about dotted strings here, not one per field.

```
dotted     ::=  component ( "." component )*
component  ::=  one or more characters, none of them "."

reference  ::=  "$" dotted
version    ::=  digits ( "." digits )*
digits     ::=  one or more ASCII digits, "0" to "9"
```

In words: a dotted name is one or more DOT-SEPARATED COMPONENTS and **every
component is non-empty**. A string that is empty, that begins with a dot, that
ends with a dot, or that contains two dots in a row is **refused at load**,
naming the path of the field that carried it.

**A REFERENCE NAME** is that, after the `$`, with no restriction on what a
component is made of.

*Wrong value:* `$keys..ref`, `$keys.signing.ref.`, `$.hashedChallenge`, `$` —
each a named load failure, none of them ever reaching a card.

**`schemaVersion`** is that, with ONE WORD ADDED: every component is a run of
ASCII digits, so the first component is a number the library can compare against
the major versions it implements. This is the grammar that
`Schema/card-profile.schema.json` has declared for the field all along —
`^[0-9]+(\.[0-9]+)*$` — and the two loaders now enforce exactly it, instead of
each reading up to the first dot in its own way.

*Accepted:* `"1"`, `"1.0"`, `"1.2.3"`. Also `"01"`, which is a digit run whose
value is 1; a leading zero is not this rule's business.

*Wrong value:* `""`, `".1"`, `"..1"`, `"1."` — an empty component, exactly as
for a reference name. And `"v1"`, `"1.0-beta"` — a component that is not
digits. Each is a named load failure against `schemaVersion`, reported as an
invalid value rather than as an unsupported version, because a string that is
not a version names no major version to call unsupported.

**REFUSING THESE NARROWS WHAT LOADS AND CHANGES THE MEANING OF NOTHING.** Every
string this rule newly refuses either meant DIFFERENT THINGS on the two
platforms — `".1"` loaded as major 1 on iOS and was refused on Android — or was
malformed under that shared schema and accepted by both loaders anyway, as
`"1."` was. A string that loaded on both platforms and meant the same thing
on both still loads and still means it. **No profile that is valid on both platforms
today changes meaning**, which is what lets this land with no migration: the
only possible effect on a profile in the field is that a malformed version now
fails at load, loudly, instead of being read two different ways.

**WHY THIS IS A LOAD-TIME REFUSAL AND NOT A PARSING CONVENTION.** A dotted name
is split on `.`, and the NUMBER OF PIECES chooses which of two branches resolves
it: exactly three pieces reads the profile's own metadata, any other count reads
the operation context. The two platforms' standard libraries disagree about empty
pieces — Swift's `split(separator:)` discards them unless asked not to, Kotlin's
`split('.')` keeps them — so `keys..ref` was three pieces on one platform and two
on the other, and `keys.signing.ref.` was four on one and three on the other. One
profile, both platforms accepting it, and a DIFFERENT BRANCH taken on each: the
branch decides both the octets sent to the card and the provenance stamp the
return-time check reads back.

Teaching each parser to imitate the other would have settled that disagreement
while leaving it expressible. Refusing these names at load DELETES THE SPACE the
two parsers could disagree in — no loaded profile carries an empty component, so
no split is ever asked what an empty component means. The two parsers were made
identical as well, both keeping empty pieces, so that a later edit to this
refusal cannot quietly reopen a platform difference; it can only move both
platforms at once.

**`schemaVersion` HAD THE SAME DEFECT ONE FIELD EARLIER, AND IT IS WHY THE TWO
GRAMMARS ARE NOW ONE.** Each loader read the major version its own way — iOS
split the string and took the first piece, discarding empty ones; Android took
everything before the first dot — so `".1"` and `"..1"` LOADED AS MAJOR 1 ON iOS
AND WERE REFUSED ON ANDROID. The same profile, accepted by one platform and
rejected by the other, which is worse than the reference-name case: there both
platforms at least agreed to load. The remedy is the same and it is stated once,
above, for both fields — because a format with two different rules about dotted
strings is a format that will grow a third.

---

## The operations, and what the library does with each

Five names are special. Everything else a profile defines is reachable through
`EIDReader.run`, on equal terms.

| Operation | The library's contract with it |
|---|---|
| `establishSession` | **Run first, before every other operation, always.** This is where the card's security parameters are read, the engine is prepared, and the secure channel comes up. A profile without it cannot do anything, and the failure arrives at the call rather than with a card held against the phone. |
| `signChallenge` | **Must hash the challenge and then sign what it hashed, and the load refuses it otherwise.** One `native` `hashChallenge` step, hashing `challenge`; no other step anywhere in the list may write the key that step produces, before it or after it; every `pso` must send that key by reference; and the step that writes `signedChallenge` must itself be a `pso`, sending that key, standing after the hash step. There must be one — an operation that hashes and returns nothing is refused too. **And the value is checked again when it is handed back**, from what actually ran; see "What the library checks when it hands a value back" below. Whatever it leaves under `certificate` and `certificateChain` is returned alongside the signature. |
| `readCertificateChain` | Must leave the certificate under `certificate`; a chain, if it reads one, under `certificateChain`. Both must have been READ OFF THE CARD, which is checked when they are handed back. |
| `changePin` | Must contain at least one `changeReferenceData` step. |
| `unblockCard` | Same, and the replacement value is the caller's — the library writes no fixed value of its own. One predecessor did, so every unblocked card in the field ended up sharing a PIN. |

`requires` on an operation lists the credentials that must ALREADY be established
before its first step runs. It is checked before the first step and not before
the step that needs it: an operation that cannot proceed must reach the card
**zero** times, because a half-run ceremony leaves the card in a state neither
side agreed on. Note that a `pace` step INSIDE an operation establishes its
credential during that operation, so it cannot also be listed in that same
operation's `requires`.

### The pre-write check, and what a profile owes it

**Every** convenience method — and `run` — accepts an optional check that the
library calls **once, inside the card session, immediately before the first step
this library cannot promise leaves the card as it found it**, handing it a
snapshot of the operation context. Throwing from it abandons the operation with
that error unchanged and **that step is never dispatched**: it is not that the
command fails, it is that the command is never encoded and never reaches the
card.

**THIS PARAGRAPH USED TO SAY "IMMEDIATELY BEFORE THE FIRST `changeReferenceData`
STEP", AND THAT IS NO LONGER THE PREDICATE.** It fires before the first step
whose effect on retained card state the library cannot vouch for, which is a
known write **or** a step whose mode you choose:

| Step kind | What the library knows |
|---|---|
| `select`, `readBinary`, `generalAuthenticate`, `verify` | It cannot mutate. The library builds the whole command header and no parameter you supply changes what the instruction is for. |
| `changeReferenceData` | It mutates. It exists in order to replace data the card keeps. |
| `mse`, `pso` | **You decide, and the library cannot.** Both instructions admit modes whose effect on retained state differs, and the mode is chosen by parameters you write. |
| `native` | **The host decides.** It is code the host registered under a name you wrote. The library cannot see inside it and does not own it; a host that registers a native operation that writes owns the check itself. |

So a `signChallenge` that reaches `mse` and `pso` — which every real signing
ceremony does — now gets a barrier, where before it was told there was nothing to
guard. Nothing moved for `changePin` and `unblockCard`: their other steps are all
decidably inert, so the check fires exactly where it always did.

That is what makes "read the certificate, compare an identifier in it against the
signed-in user, and abort if they do not match" expressible. **For it to have
anything to look at, the profile must read that certificate BEFORE the step it
guards** — which is why the template's `changePin` and `unblockCard` both read
the holder's certificate as their first card-touching step. A profile that writes
without reading first is not wrong, but a check placed in front of it will find an
empty context, and the caller will have to decide what that means.

Supplying a check for an operation in which **every** step is one the library can
vouch for is refused **before the connection is taken**, by name. A check that
silently never fires is worse than no check at all. For a
`readCertificateChain` that genuinely is nothing but reads, that refusal is the
right answer rather than an awkward one: you are being told, truthfully and
before the card is reached, that there was nothing here to stop.

### What the library checks when it hands a value back

The load-time rules above are decided from your profile alone, before a card is
reached. They are not the whole of it, because some of what the interpreter does
is not visible in a step list: the key a step writes when it declares no `into`,
which entry a dotted name resolves against, and what a `pso` you parameterised
actually computed. **So `signChallenge` and `readCertificateChain` also check,
at the moment they return, where the value they are about to hand back came
from.** The library records the origin of every value as it produces it, and the
two methods read it back:

* `signChallenge` returns only octets that are **the card's answer to a `pso`
  whose data field was the library's own digest, taken with the algorithm the
  caller chose, of the challenge the caller supplied** — and only when **exactly
  one** such answer was kept during the operation. Two kept answers to the same
  digest make it a guess which one is the signature, and the library will not
  guess. A `pso` whose answer you discard — no `into` — is not counted, so a
  ceremony that sends the digest to the card twice and keeps one answer is fine.
* `readCertificateChain` returns only octets **read out of a card file**, and
  `signChallenge` applies the same rule to whatever it finds under `certificate`
  and `certificateChain` — with absence permitted there, because a signing
  profile need not read either.

What this does **not** claim: that a signature verifies, or that your `p1` and
`p2` named a signing operation. Neither is knowledge this library holds. If your
card's signing ceremony cannot be expressed in this shape, write an operation
under a name of your own and run it through `EIDReader.run`, where the library
makes no promise about what comes back and the question is yours.

### What a card-file stamp claims, and what your server still owes

**A card-file stamp says the octets CAME OFF A CARD FILE. It does not say they
came off a PARTICULAR one.** The distinction is the whole of this section, and
it is a property of the design rather than a gap in it.

Your profile chooses which `files` entry the certificate is read from. A profile
that reads a different file into the `certificate` key gets octets that really
were read off the card, so the stamp is TRUTHFUL and `signChallenge` returns
normally — with whatever that other file holds. The check above cannot see the
substitution, because the thing substituted is the profile's own choice and the
profile is the input, not the adversary the check was built for.

**What the library still promises there, and it is not nothing:** the octets
were NOT INVENTED. Anything the host handed in, anything a step computed and
anything a native operation produced is stamped as such and is REFUSED at
return; only a value read out of a card file survives. So a certificate you are
handed came off the card in front of the reader, and the question left open is
only WHICH FILE on it.

**That remaining question is your server's, and this library does not answer
it and does not claim to:** binding a certificate to an expected identity —
validating the chain to an issuer you trust, matching the subject to the user
who is signed in, and checking revocation — belongs to your own back end, which
is the only party that knows who was expected.

**WHY THE LIBRARY STOPS HERE RATHER THAN NAMING THE FILE.** A stamp could carry
the profile's NAME for the file it read, and it would be worth little: that name
is chosen by the same profile that chose the read, so it would catch a careless
profile and not a hostile one. Carrying the file's REAL identifier instead would
mean this library holding card identifiers, which it refuses on principle — see
the rule at the top of this document — and which its constants gate forbids by
shape rather than by list. So the library states its limit precisely and leaves
the identity question where the knowledge to answer it actually is.

---

## Writing one for a card nobody documented

1. Start from `template-profile.json`. Copy it into your own repository.
2. Replace `card.id` and `card.name` FIRST, before anything else, so that the
   start-up check above stops recognising it and nothing you produce can be
   mistaken for the shipped template.
3. Get `establishSession` working before anything else. Until the secure channel
   comes up, nothing else can be tried.
4. Work one file at a time. Add the file, add a one-step operation that selects
   it, and run that. A `fileNotFound` is information; anything else means the
   MODE is wrong rather than the identifier.
5. Only then write the multi-step operations.
6. Record, beside each value in your own repository, which of the three
   provenances it has. The next person to touch it will need to know which values
   are documented and which are guesses.

---

## Before you commit anything, in either repository

* Does the diff contain a file identifier, a directory path, a password
  reference, a key reference, an application identifier or a status-word
  reinterpretation belonging to a REAL card? In code, in a test, in a fixture, in
  a document, in a comment, or in the commit message?
* If yes: it does not go here. It goes in the application repository.
* The constants gate will tell you. Believe it.
