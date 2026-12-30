//! Compiled, deterministic pure-Rust agentic skill evaluators.
//! Zero filesystem, network, subprocess, or LLM access; never reflects raw untrusted input.

#[cfg(feature = "barberism")]
pub mod barberism;
#[cfg(feature = "barberism")]
mod barberism_diff;
#[cfg(feature = "barberism")]
mod barberism_lang;
#[cfg(feature = "barberism")]
mod barberism_tone;
#[cfg(feature = "design")]
pub mod design;
#[cfg(feature = "writing")]
pub mod humanizer;

#[cfg(any(feature = "writing", feature = "barberism", feature = "design"))]
use std::borrow::Cow;

/// Normalize `\r\n` and lone `\r` line endings into `\n` for cross-platform determinism.
#[cfg(any(feature = "writing", feature = "barberism", feature = "design"))]
pub(crate) fn normalize_newlines(input: &str) -> Cow<'_, str> {
    if input.contains('\r') {
        Cow::Owned(input.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Cow::Borrowed(input)
    }
}
