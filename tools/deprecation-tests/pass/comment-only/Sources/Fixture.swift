// Fixture: mentions the invented deprecated symbol only in prose, exactly as
// this codebase documents retained deprecations next to their call sites.
// The gate must NOT fire on a comment.
//
// WIDGET_legacy_free is deprecated upstream; see WIDGET_legacy_multiline too.
func doSomething() {
    // no call here, just documentation naming the symbol
}
