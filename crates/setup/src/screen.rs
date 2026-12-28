//! The questions. Nothing changes before the person types the word `install`.

use std::io::{self, BufRead, Write};

use protocol::by_hand::wrapped;

use crate::install::install;
use crate::look::{Look, Sources};
use crate::parts::{PARTS, Part};
use crate::system::System;
use crate::{Stop, by_hand};

/// The word that starts the install.
const INSTALL: &str = "install";

/// What the person answers to the question of a part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Yes,
    No,
    Commands,
}

/// The terminal of the person.
struct Terminal<'a> {
    input: &'a mut dyn BufRead,
    output: &'a mut dyn Write,
}

impl Terminal<'_> {
    fn say(&mut self, text: &str) -> Result<(), Stop> {
        writeln!(self.output, "{text}")
            .and_then(|()| self.output.flush())
            .map_err(|e| lost(&e))
    }

    /// A sentence in lines that fit the screen.
    fn sentence(&mut self, text: &str) -> Result<(), Stop> {
        self.say(wrapped(text, "", "").trim_end())
    }

    /// The next line. `None` at the end of the input.
    fn ask(&mut self, question: &str) -> Result<Option<String>, Stop> {
        write!(self.output, "{question} ")
            .and_then(|()| self.output.flush())
            .map_err(|e| lost(&e))?;
        let mut line = Vec::new();
        let read = self.input.read_until(b'\n', &mut line);
        if read.map_err(|e| lost(&e))? == 0 {
            self.say("")?;
            return Ok(None);
        }
        Ok(Some(String::from_utf8_lossy(&line).trim().to_string()))
    }

    fn answer(&mut self) -> Result<Answer, Stop> {
        loop {
            let line = self.ask("Install this part? Type yes, no or commands [no]:")?;
            match line.as_deref() {
                Some("yes") => return Ok(Answer::Yes),
                None | Some("" | "no") => return Ok(Answer::No),
                Some("commands") => return Ok(Answer::Commands),
                Some(_) => self.say("Type the whole word: yes, no or commands.")?,
            }
        }
    }
}

fn lost(error: &io::Error) -> Stop {
    Stop::new("io_error", format!("the terminal: {error}"))
}

/// Shows the parts, asks for each one that is not there, and installs those that the person accepts.
pub fn run<S: System>(
    system: &S,
    sources: &Sources,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<(), Stop> {
    let mut look = Look::new(system, sources)?;
    let mut terminal = Terminal { input, output };
    let setup = &sources.setup;
    terminal.say(&format!(
        "Seawall setup for the target {}\nRead key: {}\n",
        setup.target(),
        setup.fingerprint()
    ))?;
    terminal.sentence(
        "Compare this key with the one that \"seawall target setup\" printed. If it differs, stop here \
         with Ctrl-C.",
    )?;
    terminal.sentence(
        "Nothing changes until you type \"install\" at the end. This program installs only reads. \
         The fixes stay in helper/install.md.",
    )?;
    let mut chosen = Vec::new();
    for (at, part) in PARTS.iter().enumerate() {
        terminal.say(&format!("\n{} of {}. {}", at + 1, PARTS.len(), part.title))?;
        if look.installed(at) {
            // An earlier run can have ended before its test calls.
            terminal.say("Installed already. To test it, run as root:")?;
            terminal.say(&by_hand::check(part).join("\n"))?;
            continue;
        }
        show(&mut terminal, part)?;
        let now = part.is_first() || look.installed(0);
        let answer = loop {
            match terminal.answer()? {
                Answer::Commands => {
                    terminal.say(&by_hand::text(part, look.to_do(at), setup, now))?;
                    terminal.say(if now {
                        "If you ran these commands, answer no."
                    } else {
                        "To run these commands yourself later, answer no."
                    })?;
                }
                answer => break answer == Answer::Yes,
            }
        };
        if answer {
            chosen.push(at);
        } else if part.is_first() {
            // The person can have run the commands in another terminal.
            look = Look::new(system, sources)?;
            if !look.installed(at) {
                terminal.sentence(
                    "The other parts need this one, so there is no question about them. To see \
                     their commands, run the commands of this part first and start this program \
                     again.",
                )?;
                break;
            }
            terminal.say("This part is there now, so the questions go on.")?;
        }
    }
    if chosen.is_empty() {
        return terminal.say("\nThis program changed nothing.");
    }
    terminal.say("\nThis comes onto the server:")?;
    for step in chosen.iter().flat_map(|&at| look.to_do(at)) {
        for line in step.list() {
            terminal.say(&format!("  {line}"))?;
        }
    }
    let word = terminal.ask("Type install to go on. Every other answer changes nothing:")?;
    if word.as_deref() != Some(INSTALL) {
        return terminal.say("This program changed nothing.");
    }
    // A line that the terminal does not take is no reason to stop in the middle of a part.
    install(system, sources, &chosen, &mut |line| {
        let _ = terminal.say(line);
    })?;
    terminal.say(&format!(
        "\nInstalled. Next, on the tool's machine: seawall check --target {}",
        setup.target()
    ))
}

fn show(terminal: &mut Terminal<'_>, part: &Part) -> Result<(), Stop> {
    for (name, text) in [
        ("What", part.what),
        ("Why", part.why),
        ("Rights", part.rights),
        ("Risk", part.risk),
        (
            "Way back",
            "the UNDO of its commands. Answer \"commands\" and save the text before you install, \
             because the program does not show it for a part that is installed.",
        ),
    ] {
        let text = wrapped(&format!("{name}: {text}"), "", "  ");
        terminal.say(text.trim_end())?;
    }
    Ok(())
}
