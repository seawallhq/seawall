//! `kmod`: whether a module is loaded, from `/proc/modules`, and whether it can load, from what
//! `modprobe -n -v --show-depends` prints. `modprobe` reads the files of `modprobe.d` itself, so no
//! rule of theirs is read a second time here.
//!
//! In a module name, `-` and `_` are equal. No error and no value holds a line of the output,
//! because the options of a module can hold a secret.

use super::{ParseError, all_digits, fields, lines};

const FORM: ParseError = ParseError("modprobe printed an unexpected form");

/// The commands that load nothing.
const NO_COMMANDS: [&str; 4] = ["/bin/false", "/bin/true", "/usr/bin/false", "/usr/bin/true"];

/// The name as the kernel has it.
fn normal(name: &str) -> String {
    name.replace('-', "_")
}

/// Whether `/proc/modules` lists the module.
pub fn is_loaded(name: &str, text: &str) -> Result<bool, ParseError> {
    let name = normal(name);
    let mut loaded = false;
    for line in text.lines() {
        match fields(line)[..] {
            [module, size, _, _, _, ..] if all_digits(size) => loaded |= normal(module) == name,
            _ => return Err(ParseError("/proc/modules has an unexpected form")),
        }
    }
    Ok(loaded)
}

/// What `modprobe -n -v --show-depends -- <name>` would do, from its output with exit 0: `loadable`,
/// `disabled`, or `absent` for a module that is built in and so not there to load.
///
/// The lines of the modules that this one needs come before its own, and the lines of a `softdep`
/// with `post` after it. So neither the first nor the last line decides alone, but the last
/// `install` line is the one of this module when it has one.
///
/// When a module that this one needs is disabled, `modprobe` stops there, and the answer is still
/// `loadable`: the output does not tell such a module from one of a `softdep`, whose failure
/// `modprobe` ignores.
pub fn state(name: &str, text: &str) -> Result<&'static str, ParseError> {
    // `alias <name> off` in `modprobe.d` stops only a request for this name. The kernel can ask for
    // the module by another alias, which still loads it.
    if text.is_empty() {
        return Ok("loadable");
    }
    let name = normal(name);
    // The module is there, it is built in, an `insmod` line comes after the last `install` line.
    let (mut own, mut own_builtin, mut loads) = (false, false, false);
    // Whether the last `install` line loads nothing. `None` with no such line.
    let mut disabled = None;
    for line in lines(text) {
        let (word, rest) = line.split_once(' ').ok_or(FORM)?;
        match word {
            "insmod" => {
                own |= normal(module_of(rest)?) == name;
                loads = true;
            }
            "builtin" => own_builtin |= normal(rest.trim()) == name,
            "install" => {
                disabled = Some(loads_nothing(rest));
                loads = false;
            }
            _ => return Err(FORM),
        }
    }
    Ok(if own {
        "loadable"
    } else if own_builtin {
        "absent"
    } else if loads {
        "loadable"
    } else {
        match disabled {
            Some(true) => "disabled",
            Some(false) => "loadable",
            // Only built-in modules, which an alias names.
            None => "absent",
        }
    })
}

/// Whether the error text of exit 1 says that the folder of the running kernel has no such module.
pub fn not_found(stderr: &str) -> bool {
    stderr.contains(" not found in directory ")
}

/// The name of the module in an `insmod` line: its file name up to `.ko`.
fn module_of(rest: &str) -> Result<&str, ParseError> {
    let path = rest.split(' ').next().unwrap_or_default();
    let file = path.rsplit('/').next().unwrap_or_default();
    match file.split_once(".ko") {
        Some((name, "" | ".gz" | ".xz" | ".zst")) if !name.is_empty() => Ok(name),
        _ => Err(FORM),
    }
}

/// Whether the command of an `install` line loads nothing. A shell runs it, so any character with a
/// meaning for the shell can bring in a second command. The options of the module follow the
/// command.
fn loads_nothing(command: &str) -> bool {
    let words = fields(command);
    let plain = |c: u8| c.is_ascii_alphanumeric() || b"_.,:=/+-".contains(&c);
    words.first().is_some_and(|word| NO_COMMANDS.contains(word))
        && words[1..].iter().all(|word| word.bytes().all(plain))
}
