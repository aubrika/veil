//! Collection names. The lexicon namespace is the specification's one open
//! decision; it lives here and nowhere else.

/// Placeholder namespace until the domain is chosen. Change this one constant.
pub const NAMESPACE: &str = "dev.example";

pub fn key() -> String { format!("{NAMESPACE}.key") }
pub fn head() -> String { format!("{NAMESPACE}.head") }
pub fn grant() -> String { format!("{NAMESPACE}.grant") }
pub fn delivery() -> String { format!("{NAMESPACE}.delivery") }
pub fn sealed() -> String { format!("{NAMESPACE}.sealed") }
pub fn keyring() -> String { format!("{NAMESPACE}.keyring") }
pub fn link() -> String { format!("{NAMESPACE}.link") }

/// Record key used by singleton records (key, head, keyring).
pub const SELF: &str = "self";

/// Every Veil collection, in a fixed order.
pub fn all() -> Vec<String> {
    vec![key(), head(), grant(), delivery(), sealed(), keyring(), link()]
}
