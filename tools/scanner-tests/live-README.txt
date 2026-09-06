tools/scanner-tests/ — two corpora, and they answer different questions.

  rules.test + allowlist.test + fire/ + pass/
      THE ENGINE. Does the matching machinery find a constant in every
      spelling, and stay silent on the things that merely look like one? Driven
      with an INVENTED rule set, so the corpus can exercise `sequence`,
      `citable`, `byte` and `wording` — the denylist kinds this repository's own
      rules file no longer uses, but which the engine must keep working for a
      private denylist supplied through EIDKIT_EXTRA_RULES.

  card-constants.rules + constants-allowlist.txt + live-fire/ + live-pass/
      THIS REPOSITORY'S OWN RULES. Do THEY still fire? The engine corpus cannot
      answer that: a rules file that stopped matching leaves the engine
      perfectly healthy. This is the corpus that would notice.

FIXTURE NAMING
  fire/ and pass/          <rule>__<description>.txt
  live-fire/ live-pass/    <rule>__<scope>__<description>.txt

The <scope> decides BOTH the synthetic path and the synthetic ORIGIN the
fixture is fed under, because this repository's rules are scoped by both:

  src     Sources/EIDKit/Fixture.swift            origin tree
  hist    Sources/EIDKit/Fixture.swift            origin history(...)
  test    Tests/EIDKitTests/FixtureTests.swift    origin tree
  schema  Schema/fixture.schema.json              origin tree
  guard   tools/fixture.rules                     origin tree
  guardhist tools/fixture.rules                   origin history(...)
  msg     COMMIT_MSG                              origin commit-message(...)
  doc     docs/FIXTURE.md                         origin tree
  other   Package.swift                           origin tree

`src` and `hist` are the same PATH under two different origins on purpose:
together they pin the one rule in this gate that is scoped to the working tree
alone, and prove that the scoping is real in both directions.

EVERY VALUE IN THIS DIRECTORY IS INVENTED. 715C, 715C3A2D, AB01, AB01C0DE,
00FA5E11, 6F5E, D7 and E9 are not any card's anything. This is the only
directory the gate does not scan — see EXCLUDED_RE in
tools/no-card-constants.sh for why, and for what still reads it — so it is also
the only place where a real value could hide. It never has, and the reason the
engine's own comments point at these fixtures instead of quoting example bytes
is so that this stays the ONLY such place.
