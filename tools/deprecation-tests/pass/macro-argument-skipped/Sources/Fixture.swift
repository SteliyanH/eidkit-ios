// Fixture: calls the symbol that widget.h names only as an ARGUMENT to a
// declaration-generating macro (DECLARE_WIDGET_DUP). The engine does not
// resolve names from that form, so WIDGET_something is never in the
// extracted deprecated set, and this must stay clean rather than crash or
// false-fire.
func doSomething() {
    _ = WIDGET_something(nil)
}
