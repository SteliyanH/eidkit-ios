// Fixture: calls an invented "deprecated" symbol with NO allowlist entry.
// The gate must fire on this.
func doSomething() {
    let w = WIDGET_legacy_free(nil)
    _ = w
}
