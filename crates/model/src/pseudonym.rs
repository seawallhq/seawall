//! The stand-in names of the targets, which keep the real names out of a hosted prompt.
//!
//! They replace a name in a typed target field only, never inside a text: the filter refuses an
//! advisory that holds a target name. docs/designs/models_local_operation.md, "What goes into a
//! prompt", gives the rule.

use crate::Route;

/// The stand-in names for one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pseudonyms {
    route: Route,
    /// Each target name with its stand-in, in the order of the scope file.
    entries: Vec<(String, String)>,
}

impl Pseudonyms {
    /// The names must be in the order of the scope file. On the hosted route they get `target-1`,
    /// `target-2` and so on. The local route uses no stand-in, so there the set is empty.
    pub fn new(route: Route, names: &[String]) -> Self {
        let entries = match route {
            Route::Local => Vec::new(),
            Route::Hosted => names
                .iter()
                .zip(1..)
                .map(|(name, number): (_, usize)| (name.clone(), format!("target-{number}")))
                .collect(),
        };
        Pseudonyms { route, entries }
    }

    /// Each target name with its stand-in, in the order of the scope file.
    pub fn entries(&self) -> &[(String, String)] {
        &self.entries
    }

    /// What a target field of a prompt holds for a target: the stand-in on the hosted route, and the
    /// name itself on the local route. `None` is a name that the hosted set does not have, so that
    /// a real name never goes out by mistake.
    pub fn field<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        match self.route {
            Route::Local => Some(name),
            Route::Hosted => self
                .entries
                .iter()
                .find(|(real, _)| real == name)
                .map(|(_, stand_in)| stand_in.as_str()),
        }
    }
}
