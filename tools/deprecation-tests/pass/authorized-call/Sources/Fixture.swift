// Fixture: calls an invented "deprecated" symbol that IS present in
// allowlist.test for this exact path. The gate must stay clean.
func doSomething() {
    _ = WIDGET_legacy_init()
}
