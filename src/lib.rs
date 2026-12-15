//! RustyNotes+ Decrypt: open and make RustyNotes+ encrypted files without the app.
//!
//! RustyNotes+ files are standard age files. This crate adds the one key kind age has no native
//! recipient for, full post-quantum ML-KEM-1024 ([`mlkem`]), and reads RustyNotes+ key files and
//! key backups ([`keys`]). The RustyNotes+ app uses the same [`mlkem`] code.
pub mod cli;
pub mod keys;
pub mod mlkem;

/// Shown by `--version` and at the top of `--help`.
pub const VERSION: &str = "01.00.00";
