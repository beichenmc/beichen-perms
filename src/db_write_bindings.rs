//! Generated bindings for the additive `beichenmc:db-write@0.1.0` host
//! extension (operator-named prepared statements on a separate write
//! connection). Kept in its own module/world so the frozen
//! `beichenmc:plugin@0.14.0` package stays untouched.
wit_bindgen::generate!({
    world: "extension",
    path: "wit-db-write",
});
