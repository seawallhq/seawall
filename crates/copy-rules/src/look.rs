//! A look: the names of what the rules let out, and numbers for everything that stays.

use std::collections::BTreeMap;

use crate::class::{Class, Reason};
use crate::path::CleanPath;
use crate::places;
use crate::tree::{Kind, Listing};

/// A file or a link that leaves because a line of the rules names it, its folder or its kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaving {
    pub path: String,
    pub class: Class,
}

/// How many files and links of one class and one ending lie in a folder. It holds no name, no size
/// and no owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Count {
    /// The folder of the files. All files below a data place, such as `/home`, count at its top.
    pub folder: String,
    pub class: Class,
    /// An ending from a closed list, or `other`. `None` for a secret store.
    pub ending: Option<&'static str>,
    pub number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    /// In the order of the paths.
    pub leaving: Vec<Leaving>,
    /// In the order of the folders.
    pub counts: Vec<Count>,
}

impl Listing {
    /// The look at the tree. Folders themselves are not counted.
    pub fn look(&self) -> Look {
        let mut leaving = Vec::new();
        let mut counts: BTreeMap<(&str, Class, Option<&'static str>), u64> = BTreeMap::new();
        for entry in self.entries().iter().filter(|e| e.kind != Kind::Folder) {
            let class = entry.class();
            let clean = CleanPath::of(entry.path());
            let named = matches!(
                entry.reason(),
                Reason::NamedFile | Reason::NamedFolder | Reason::NamedKind
            );
            if let Some(path) = clean.as_ref().filter(|_| named) {
                leaving.push(Leaving {
                    path: path.to_string(),
                    class,
                });
                continue;
            }
            let ending = match class {
                Class::C => None,
                _ => Some(clean.as_ref().map_or("other", places::shown_ending)),
            };
            *counts
                .entry((&entry.counted_at, class, ending))
                .or_default() += 1;
        }
        let count = |((folder, class, ending), number): ((&str, _, _), _)| Count {
            folder: folder.to_string(),
            class,
            ending,
            number,
        };
        Look {
            leaving,
            counts: counts.into_iter().map(count).collect(),
        }
    }
}
