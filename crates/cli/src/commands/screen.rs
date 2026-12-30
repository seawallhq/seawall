//! The screen of one plan: what a person reads before they approve it. `fix plan`, `fix approve` and
//! `fix export` print it, and `fix approve` then asks its question here. The design is
//! docs/designs/check_library.md, "Approver-signed plans", "Signing".
//!
//! Every statement on the screen is an [`Entry`] with its [`Source`]. The renderer puts "(not signed)"
//! after each one that the signature of the approver does not cover, so no caller can forget it. The
//! renderer adds nothing else but the labels of the rows, the numbers of the list and the key line of
//! the question.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};

use gateway::limits::{MAX_REASON, valid_reason};
use nix::sys::termios::{
    FlushArg, LocalFlags, SetArg, SpecialCharacterIndices, tcflush, tcgetattr, tcsetattr,
};
use protocol::by_hand::{ByHand, wrapped};
use protocol::plan_block::PlanBlock;
use protocol::recipe::{Action, CONFIRMED, Guard, PlanId, Recipe, STOPPING};
use protocol::steps::HealthType;

/// The width of the labels, with the spaces after them. The SHA-256 of a block then ends at
/// column 78, where [`wrapped`] breaks a line.
const LABEL: usize = 14;

/// The spaces before a line of a file, after those of the label.
const FILE_INDENT: usize = 5;

/// The mark of an entry with [`Source::NotSigned`]. The no-break space keeps it on one line, and the
/// renderer prints it as a space.
const MARK: &str = " (not\u{a0}signed)";

/// The question. Only Enter has no letter.
const QUESTION: &str =
    "\n[a] approve   [d] decline   [m] show the commands   [Enter] do nothing\n> ";

/// The question for the reason of a decline.
const REASON: &str = "Why? This goes into the record, so write no secret. Enter declines with no reason, \
                      Ctrl-C stops:";

/// What stands before [`REASON`] when it comes again.
const REASON_FORM: &str = "Use at most 600 characters, on one line, with ordinary spaces and no \
                           control or invisible characters.";
const _: () = assert!(MAX_REASON == 600);

/// Where the text of an entry comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Source {
    /// The recipe of the step, whose checksum is in the block.
    Recipe,
    /// A field of the block, or the SHA-256 of the block.
    Signed,
    /// The answer of the gateway, the key file or a fixed text of this command.
    NotSigned,
}

/// How an entry stands on the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Words, which the renderer breaks into lines.
    Words,
    /// Words with this number in the list of the changes.
    Numbered(usize),
    /// The text of a file, whose lines stay as they are.
    File,
    /// One whole line with no label, such as a line of the check.
    Line,
}

/// One statement on the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    /// The label of the row, or an empty text when the entry goes on with the row above.
    label: &'static str,
    form: Form,
    text: String,
    source: Source,
}

/// What the screen shows that the approver does not sign.
#[derive(Debug, Clone, Default)]
pub(super) struct Unsigned {
    /// The time at which the check found the weakness, or `None` from a gateway of an earlier version.
    pub(super) found_at: Option<String>,
    /// The health checks of the answer, each a name with its argument.
    pub(super) health: Vec<String>,
    /// Who declined an earlier plan for the finding, or `None` when nobody did.
    pub(super) declined_before: Option<DeclinedBefore>,
}

/// The last decline of an earlier plan for the same finding, as the record has it.
#[derive(Debug, Clone)]
pub(super) struct DeclinedBefore {
    pub(super) at: String,
    pub(super) by: Option<String>,
    pub(super) reason: Option<String>,
}

impl DeclinedBefore {
    pub(super) fn text(&self) -> String {
        let by = self.by.as_deref().unwrap_or("an unknown user");
        let why = match self.reason.as_ref().filter(|reason| !reason.is_empty()) {
            Some(reason) => format!("Reason: {reason}"),
            None => "No reason was given".to_string(),
        };
        format!("on {} by {by}. {why}", self.at)
    }
}

/// The entries of one plan while they are made.
struct Rows(Vec<Entry>);

impl Rows {
    fn add(&mut self, label: &'static str, form: Form, source: Source, text: impl Into<String>) {
        self.0.push(Entry {
            label,
            form,
            text: text.into(),
            source,
        });
    }

    fn words(&mut self, label: &'static str, source: Source, text: impl Into<String>) {
        self.add(label, Form::Words, source, text);
    }

    /// The actions as a list that goes on from the number `from`, each with the text that it writes or
    /// loads. Returns the last number.
    fn actions(&mut self, label: &'static str, from: usize, actions: &[Action]) -> usize {
        for (at, action) in actions.iter().enumerate() {
            let label = if at == 0 { label } else { "" };
            let form = Form::Numbered(from + at + 1);
            self.add(label, form, Source::Recipe, action.sentence());
            let text = match action {
                Action::Write(_, text) => Some(text.clone()),
                Action::Run(call, _) | Action::Repeat(call, _) => call
                    .input()
                    .map(|input| String::from_utf8_lossy(input).into_owned()),
                _ => None,
            };
            if let Some(text) = text {
                self.add("", Form::File, Source::Recipe, text);
            }
        }
        from + actions.len()
    }
}

/// The entries of a plan. `by_hand` is the shell form of the block, whose end of the plan is a time in
/// UTC.
pub(super) fn entries(
    block: &PlanBlock,
    recipe: &Recipe,
    plan: &PlanId,
    sha256: &str,
    by_hand: &ByHand,
    unsigned: &Unsigned,
) -> Vec<Entry> {
    use Source::{NotSigned, Recipe as FromRecipe, Signed};
    let mut rows = Rows(Vec::new());
    if let Some(declined) = &unsigned.declined_before {
        rows.words("Declined before: ", NotSigned, declined.text());
    }
    rows.words("Plan", Signed, &block.plan_id);
    rows.words("Server", Signed, &block.target);
    rows.words("Host key", Signed, &block.host_key);
    rows.words("Fix", FromRecipe, &recipe.title);
    for sentence in &recipe.effect {
        rows.words("", FromRecipe, sentence);
    }
    rows.words("Why", FromRecipe, recipe.why);
    rows.words("Finding", Signed, block.finding.to_string());
    let found_at = unsigned.found_at.as_deref().unwrap_or("unknown");
    rows.words("Last seen", NotSigned, found_at);
    let mut step = block.step.name().to_string();
    for word in &block.args {
        step.push(' ');
        step.push_str(word);
    }
    rows.words("Step", Signed, step);
    changes(&mut rows, block, recipe, plan);
    let rights = &recipe.rights;
    rows.words("Rights", FromRecipe, rights.sentence);
    rows.words("", FromRecipe, rights.today);
    for (label, values) in [
        ("Folders", rights.folders),
        ("Capabilities", rights.capabilities),
    ] {
        for (at, value) in values.iter().enumerate() {
            rows.words(if at == 0 { label } else { "" }, FromRecipe, *value);
        }
    }
    rows.words("Can go wrong", FromRecipe, recipe.worst_effect);
    rows.words("Before", FromRecipe, &recipe.prepare);
    after(&mut rows, block, unsigned);
    for (at, sentence) in recipe.undo_sentences(plan).into_iter().enumerate() {
        rows.words(if at == 0 { "Undo" } else { "" }, FromRecipe, sentence);
    }
    rows.words("Valid until", Signed, &by_hand.not_after);
    rows.words("Plan SHA-256", Signed, sha256);
    rows.words(
        "Lost key",
        NotSigned,
        "When a key is lost, remove it from the approvers file of every target first. Until the end \
         of the plan, an attacker who holds the executor can still use this signed plan after the \
         key is revoked.",
    );
    rows.0
}

/// What the helper does, in its order. The list `before` of the recipe is left out, because its checks
/// change nothing.
fn changes(rows: &mut Rows, block: &PlanBlock, recipe: &Recipe, plan: &PlanId) {
    let timer = recipe.undo_timer(plan);
    let mut first = recipe.first.clone();
    first.extend(recipe.save.iter().cloned());
    let delay = block.guard.and_then(|delay| u32::try_from(delay).ok());
    first.extend(delay.map(|delay| Action::StartTimer(timer.clone(), delay)));
    first.extend(recipe.change.iter().cloned());
    let mut last = recipe.keep.clone();
    if delay.is_some() {
        last.extend(recipe.mark(STOPPING));
        last.push(Action::Stop(timer.clone(), Guard::Timer));
        last.extend(recipe.mark(CONFIRMED));
        last.push(Action::Stop(timer, Guard::Service));
    } else {
        last.extend(recipe.mark(CONFIRMED));
    }
    let number = rows.actions("Changes", 0, &first);
    if delay.is_some() {
        rows.words("", Source::NotSigned, "After the confirmation:");
    }
    rows.actions("", number, &last);
}

/// What the gateway does after the change.
fn after(rows: &mut Rows, block: &PlanBlock, unsigned: &Unsigned) {
    let mut texts = Vec::new();
    for check in &unsigned.health {
        let name = check.split(' ').next().unwrap_or_default();
        texts.push(match HealthType::from_name(name) {
            Some(health) => format!("{check}: {}.", health_text(health)),
            None => check.clone(),
        });
    }
    texts.push("When a check fails, Seawall undoes the change by itself.".into());
    texts.push(match block.guard {
        Some(_) => {
            "When every check passes, Seawall confirms the change, and that stops the undo timer."
                .into()
        }
        None => "This fix has no undo timer. When the server does not answer the undo, the change \
                 stays."
            .into(),
    });
    for (at, text) in texts.into_iter().enumerate() {
        let label = if at == 0 { "After" } else { "" };
        rows.words(label, Source::NotSigned, text);
    }
}

/// The row of the key that signs. The fingerprint comes from the key file.
pub(super) fn signed_by(fingerprint: &str) -> Entry {
    Entry {
        label: "Signed by",
        form: Form::Words,
        text: fingerprint.to_string(),
        source: Source::NotSigned,
    }
}

/// The last row of `fix plan`: how an approver decides.
pub(super) fn how_to_approve(plan: &PlanId) -> Entry {
    Entry {
        label: "Approve",
        form: Form::Words,
        text: format!(
            "With \"seawall fix approve {plan}\", an approver reads this again and decides."
        ),
        source: Source::NotSigned,
    }
}

/// A line of the check that `fix plan` ran.
pub(super) fn check_result(line: String) -> Entry {
    Entry {
        label: "",
        form: Form::Line,
        text: line,
        source: Source::NotSigned,
    }
}

/// What a health check tests and what it does not test.
fn health_text(health: HealthType) -> &'static str {
    match health {
        HealthType::SshReconnect => {
            "a new SSH connection as seawall-read with the pinned host key reads the helper \
             checksum. It does not test other accounts, other services or other clients"
        }
        HealthType::TcpConnect => {
            "a TCP connection from the tool's machine to the port opens. It does not test that \
             the service answers, or a client at another address"
        }
        HealthType::PortsUnchanged => {
            "each port that listened before the step still listens, and each TCP port that then \
             accepted a connection from the tool's machine still does. The ports that the step \
             closes are left out. It does not test that a service answers"
        }
        HealthType::UnitsUnchanged => {
            "no service that ran before the step failed, restarted by itself, is still starting or is \
             gone. The services that the step stops are left out. It does not test that a service \
             works"
        }
        HealthType::FactValue => {
            "the target is read again, and the value is the one that the step sets. When the step \
             sets none, the value from before the step passes, and so does active with the same unit \
             file state. It does not test what uses the value"
        }
    }
}

/// The entries as text.
pub(super) fn render(entries: &[Entry]) -> String {
    let mut text = String::new();
    for entry in entries {
        let mark = match entry.source {
            Source::Recipe | Source::Signed => "",
            Source::NotSigned => MARK,
        };
        let marked = format!("{}{mark}", entry.text);
        let label = format!("{:LABEL$}", entry.label);
        match entry.form {
            Form::Words => {
                text.push_str(&wrapped(&marked, &label, &" ".repeat(LABEL)));
            }
            Form::Numbered(number) => {
                let first = format!("{label}{number}. ");
                let other = " ".repeat(first.len());
                text.push_str(&wrapped(&marked, &first, &other));
            }
            Form::File => {
                let indent = " ".repeat(LABEL + FILE_INDENT);
                // The width of a tab depends on the terminal.
                for line in marked.replace('\t', "    ").lines() {
                    text.push_str(&format!("{indent}{line}\n"));
                }
            }
            Form::Line => {
                text.push_str(&marked);
                text.push('\n');
            }
        }
    }
    text.replace('\u{a0}', " ")
}

/// The terminal of the person who decides.
pub(super) trait Terminal {
    /// Writes the whole text.
    fn write(&mut self, text: &str) -> io::Result<()>;
    /// Drops what was typed and not read yet.
    fn drop_typed(&mut self) -> io::Result<()>;
    /// Reads one line with its line feed. Without one, the input has ended.
    fn read_line(&mut self) -> io::Result<Vec<u8>>;
    /// Drops what follows a line that was read, such as the other lines of a pasted text, and says
    /// whether there was any.
    fn drop_rest(&mut self) -> io::Result<bool>;
}

/// `/dev/tty`. The screen and the question go there and the answer comes from there, so a person never
/// answers a question whose screen went to a file.
pub(super) struct Tty(File);

impl Tty {
    pub(super) fn open() -> io::Result<Self> {
        let tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
        Ok(Self(tty))
    }
}

impl Terminal for Tty {
    fn write(&mut self, text: &str) -> io::Result<()> {
        self.0.write_all(text.as_bytes())
    }

    fn drop_typed(&mut self) -> io::Result<()> {
        Ok(tcflush(&self.0, FlushArg::TCIFLUSH)?)
    }

    fn read_line(&mut self) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        BufReader::new(&self.0).read_until(b'\n', &mut line)?;
        Ok(line)
    }

    /// A terminal in line mode does not report a last line that has no line feed yet. So this reads
    /// without the line mode until nothing comes for 0.2 seconds. The keys that send a signal are off in
    /// that time, because a signal could end the command before it sets the mode back.
    fn drop_rest(&mut self) -> io::Result<bool> {
        let before = tcgetattr(&self.0)?;
        let mut now = before.clone();
        now.local_flags
            .remove(LocalFlags::ICANON | LocalFlags::ISIG);
        now.control_chars[SpecialCharacterIndices::VMIN as usize] = 0;
        now.control_chars[SpecialCharacterIndices::VTIME as usize] = 2;
        tcsetattr(&self.0, SetArg::TCSANOW, &now)?;
        let mut rest = [0; 1024];
        let mut any = false;
        let read = loop {
            match self.0.read(&mut rest) {
                Ok(0) => break Ok(any),
                Ok(_) => any = true,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        };
        tcsetattr(&self.0, SetArg::TCSANOW, &before)?;
        read
    }
}

/// What the person decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Answer {
    Approve,
    Decline,
    Nothing,
}

/// Shows the screen and asks until there is an answer. `m` prints the commands by hand and asks again,
/// and so does every text that is no answer. A key that was pressed before the question never answers
/// it. An error means that nobody has decided.
pub(super) fn ask(
    terminal: &mut impl Terminal,
    screen: &str,
    by_hand: &ByHand,
) -> io::Result<Answer> {
    terminal.write(screen)?;
    loop {
        terminal.drop_typed()?;
        terminal.write(QUESTION)?;
        let line = terminal.read_line()?;
        if !line.ends_with(b"\n") {
            return Ok(Answer::Nothing);
        }
        match line.trim_ascii() {
            b"a" => return Ok(Answer::Approve),
            b"d" => return Ok(Answer::Decline),
            b"" => return Ok(Answer::Nothing),
            b"m" => terminal.write(&format!("\n{}", by_hand.text()))?,
            _ => {}
        }
    }
}

/// Asks for the reason of a decline until it has the form that the gateway takes. A line with more text
/// after it is no answer, because the record would keep only a part of a pasted reason. The inner `None`
/// is Enter alone, a decline with no reason. The outer `None` is the end of the input, which declines
/// nothing.
pub(super) fn ask_reason(terminal: &mut impl Terminal) -> io::Result<Option<Option<String>>> {
    let mut form = String::new();
    loop {
        terminal.drop_typed()?;
        terminal.write(&format!("\n{form}{}> ", wrapped(REASON, "", "")))?;
        let line = terminal.read_line()?;
        if !line.ends_with(b"\n") {
            return Ok(None);
        }
        if terminal.drop_rest()? {
            form = wrapped(REASON_FORM, "", "");
            continue;
        }
        match std::str::from_utf8(&line).map(str::trim) {
            Ok("") => return Ok(Some(None)),
            Ok(reason) if valid_reason(reason) => return Ok(Some(Some(reason.to_string()))),
            _ => form = wrapped(REASON_FORM, "", ""),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::approve::{Given, Shown, checked, decide, sha256_hex};
    use super::super::fix::plan_outcome;
    use super::*;
    use protocol::plan_block::Finding;
    use protocol::recipe::checksum_of;
    use protocol::release::Family;
    use protocol::steps::StepType;
    use serde_json::json;

    const ID: &str = "p0123456789abcdef";
    const FOUND_AT: &str = "2026-12-18T08:14:00Z";
    /// No test here sends a request.
    const NO_GATEWAY: &str = "/nonexistent/gw.sock";
    const KEY: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

    /// A block of each fix.
    fn blocks() -> [PlanBlock; 3] {
        [
            (
                StepType::SshDisablePasswordLogin,
                "ssh-password-login",
                &[][..],
                Some(300),
            ),
            (
                StepType::AccountLock,
                "default-account-unlocked",
                &["guest"],
                None,
            ),
            (
                StepType::FirewallRestrictPort,
                "management-port-public",
                &["5432", "10.0.0.0/8,2001:db8::/32"],
                Some(300),
            ),
        ]
        .map(|(step, check, args, guard)| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            PlanBlock {
                target: "web-1".into(),
                host_key: format!("SHA256:{}", "A".repeat(43)),
                plan_id: ID.into(),
                finding: Finding {
                    check: check.into(),
                    item: args.first().cloned(),
                },
                step,
                recipe: checksum_of(step, &args, ID, guard, Family::Debian).unwrap(),
                args,
                guard,
                not_after: 1_798_000_000,
                nonce: "0123456789abcdef0123456789abcdef".into(),
            }
        })
    }

    fn text_of(block: &PlanBlock) -> String {
        String::from_utf8(block.to_bytes().unwrap()).unwrap()
    }

    /// The health checks of the step: each name and its argument.
    fn health_of(block: &PlanBlock) -> Vec<(&'static str, Option<String>)> {
        let words: Vec<&str> = block.args.iter().map(String::as_str).collect();
        let checks = block.step.health_checks(&words).into_iter();
        checks
            .map(|(health, argument)| (health.name(), argument))
            .collect()
    }

    /// An earlier decline, whose row must have its mark too.
    fn declined_before() -> serde_json::Value {
        json!({"plan_id": "p1", "at": FOUND_AT, "by": "alice", "reason": "ours"})
    }

    fn shown(block: &PlanBlock) -> Shown {
        let text = text_of(block);
        let health = health_of(block).into_iter();
        let given = Given {
            id: ID,
            target: "web-1",
            text: &text,
            sha256: &sha256_hex(text.as_bytes()),
            check: Some(&block.finding.check),
            health: Some(
                health
                    .map(|(name, argument)| match argument {
                        Some(argument) => format!("{name} {argument}"),
                        None => name.to_string(),
                    })
                    .collect(),
            ),
            found_at: Some(&json!(FOUND_AT)),
            declined_before: Some(&declined_before()),
        };
        checked(&given).unwrap_or_else(|(_, detail)| panic!("{detail}"))
    }

    /// A terminal that types these lines, and fails a write of more than `room` bytes.
    struct Fake {
        lines: Vec<&'static str>,
        room: usize,
        text: String,
    }

    impl Terminal for Fake {
        fn write(&mut self, text: &str) -> io::Result<()> {
            let fits = text.len().min(self.room);
            self.text.push_str(&text[..fits]);
            if fits < text.len() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Ok(())
        }

        fn drop_typed(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn read_line(&mut self) -> io::Result<Vec<u8>> {
            let line = self.lines.pop().ok_or(io::ErrorKind::Other)?;
            Ok(line.into())
        }

        fn drop_rest(&mut self) -> io::Result<bool> {
            Ok(false)
        }
    }

    /// Every value of the text of the recipe. Its checksum in the block covers them all.
    fn recipe_values(block: &PlanBlock) -> Vec<String> {
        let recipe = Recipe::of_block(block).unwrap();
        let guard = block.guard.map(|delay| delay.try_into().unwrap());
        let text = recipe.text(&PlanId::new(ID).unwrap(), guard);
        assert_eq!(sha256_hex(text.as_bytes()), block.recipe);
        let plain = |value: &str| {
            let value = value.replace(r"\n", "\n").replace(r"\t", "    ");
            let value = value.replace(r#"\""#, "\"").replace(r"\'", "'");
            assert!(!value.contains('\\'), "{value}");
            value
        };
        text.lines()
            .map(|line| line.split_once(' ').unwrap().1)
            .map(|quoted| plain(&quoted[1..quoted.len() - 1]))
            .collect()
    }

    /// The statements of a printed screen, each on one line, and each file text as one value. A line
    /// belongs to the one above only when its first word did not fit there and the text above is not a
    /// whole `known` value yet.
    fn statements(screen: &str, known: &[String]) -> Vec<String> {
        const LABELS: [&str; 19] = [
            "",
            "Plan",
            "Server",
            "Host key",
            "Fix",
            "Why",
            "Finding",
            "Last seen",
            "Step",
            "Changes",
            "Rights",
            "Folders",
            "Capabilities",
            "Can go wrong",
            "Before",
            "After",
            "Undo",
            "Valid until",
            "Plan SHA-256",
        ];
        const LAST_LABELS: [&str; 3] = ["Lost key", "Signed by", "Approve"];
        const QUESTION_LINES: [&str; 3] = [
            "",
            "[a] approve   [d] decline   [m] show the commands   [Enter] do nothing",
            "> ",
        ];
        let mut found: Vec<String> = Vec::new();
        let mut above = "";
        for line in screen.split('\n') {
            let file = |line: &str| line.starts_with(&" ".repeat(LABEL + FILE_INDENT));
            let (label, text) = line.split_at_checked(LABEL).unwrap_or(("", line));
            let label = label.trim_end();
            if QUESTION_LINES.contains(&line) {
                // The key line of the question.
            } else if file(line) {
                let text = &line[LABEL + FILE_INDENT..];
                match found.last_mut().filter(|_| file(above)) {
                    Some(last) => *last = format!("{last}\n{text}"),
                    None => found.push(text.to_string()),
                }
            } else if !LABELS.contains(&label) && !LAST_LABELS.contains(&label) {
                found.push(line.to_string());
            } else {
                let start = text.trim_start();
                // A number stands at the start of a row only.
                let numbered = text.split_once(". ").filter(|(number, _)| {
                    !number.is_empty() && number.bytes().all(|c| c.is_ascii_digit())
                });
                let word = start.split(' ').next().unwrap();
                // The mark stays whole.
                let word = if word == "(not" { "(not signed)" } else { word };
                let full = above.len() + 1 + word.len() > 78;
                let goes_on = label.is_empty() && numbered.is_none() && full && !file(above);
                match found
                    .last_mut()
                    .filter(|last| goes_on && !known.contains(last))
                {
                    Some(last) => *last = format!("{last} {start}"),
                    None => found.push(numbered.map_or(start, |(_, text)| text).to_string()),
                }
            }
            above = line;
        }
        found
    }

    /// What `fix approve` and `fix plan` really print, statement by statement: a value of the recipe, a
    /// value of the block, or a text with the mark.
    #[test]
    fn each_line_has_its_source() {
        for block in blocks() {
            let mut terminal = Fake {
                lines: vec!["\n"],
                room: usize::MAX,
                text: String::new(),
            };
            assert!(decide(&mut terminal, NO_GATEWAY.as_ref(), &[shown(&block)], KEY).is_err());
            let approve = terminal.text;

            let text = text_of(&block);
            let health: Vec<_> = health_of(&block)
                .into_iter()
                .map(|(name, argument)| json!({"health": name, "argument": argument}))
                .collect();
            let answer = json!({
                "ok": true,
                "plan": {
                    "plan_id": ID,
                    "check": block.finding.check,
                    "argument": block.finding.item,
                    "step": block.step.name(),
                    "params": block.args,
                    "reachability_affecting": block.guard.is_some(),
                    "guard_delay": block.guard,
                    "health": health,
                    "expires": "2026-12-23T00:26:40Z",
                    "block": text,
                    "block_sha256": sha256_hex(text.as_bytes()),
                },
                "found_at": FOUND_AT,
                "declined_before": declined_before(),
                "lines": [{"target": "web-1", "check": block.finding.check, "state": "finding", "reason": null, "results": [], "fingerprint": "a".repeat(64)}],
                "fingerprint": "a".repeat(64),
            });
            let plan = plan_outcome(answer.to_string().as_bytes(), "web-1");
            assert_eq!(plan.code, 0, "{:?}", plan.error_text);

            // A file text ends in a line feed, which the split of the screen takes.
            let recipe: Vec<String> = recipe_values(&block)
                .iter()
                .map(|value| value.trim_end_matches('\n').to_string())
                .collect();
            let mut step = vec![block.step.name().to_string()];
            step.extend(block.args.iter().cloned());
            let signed = [
                ID.to_string(),
                block.target.clone(),
                block.host_key.clone(),
                block.finding.to_string(),
                step.join(" "),
                protocol::plan_block::format_utc(block.not_after).unwrap(),
                sha256_hex(text.as_bytes()),
            ];
            let known = [recipe.as_slice(), &signed].concat();
            for screen in [approve, plan.lines.join("\n")] {
                let mut from_recipe = 0;
                for statement in statements(&screen, &known) {
                    from_recipe += usize::from(recipe.contains(&statement));
                    assert!(
                        known.contains(&statement) || statement.ends_with(" (not signed)"),
                        "{statement:?} has no source in:\n{screen}"
                    );
                }
                assert!(from_recipe > 10, "{screen}");
                let row =
                    format!("Declined before: on {FOUND_AT} by alice. Reason: ours (not signed)\n");
                assert_eq!(screen.matches(&row).count(), 1, "{screen}");
            }
        }
    }

    /// The row comes from the recipe, whose checksum the approver signs, and not from another look
    /// at the table. The helper performs no step type with a table yet, so the block and the recipe
    /// are put together here, with the text of another entry in the recipe.
    #[test]
    fn what_can_go_wrong_is_the_text_of_the_recipe() {
        let [mut block, ..] = blocks();
        let plan = PlanId::new(ID).unwrap();
        let by_hand = ByHand::new(&block).unwrap();
        let mut recipe = Recipe::of_block(&block).unwrap();
        block.step = StepType::SysctlSet;
        block.args = vec!["net.ipv4.ip_forward-0".into()];
        let other = StepType::SysctlSet.worst_effect(&["kernel.sysrq-176"]);
        recipe.worst_effect = other.unwrap();
        let rows = entries(&block, &recipe, &plan, "", &by_hand, &Unsigned::default());
        let row = rows.iter().find(|row| row.label == "Can go wrong").unwrap();
        assert_eq!(row.text, recipe.worst_effect);
        assert_eq!(row.source, Source::Recipe);
    }

    /// A screen that a person did not see whole, or an answer that did not come, decides nothing.
    #[test]
    fn a_screen_that_breaks_off_asks_nothing() {
        let [block, ..] = blocks();
        for (lines, room) in [(vec!["a\n"], 900), (vec![], usize::MAX)] {
            let mut terminal = Fake {
                lines,
                room,
                text: String::new(),
            };
            let outcome =
                decide(&mut terminal, NO_GATEWAY.as_ref(), &[shown(&block)], KEY).unwrap_err();
            assert_eq!(outcome.json["error"], "terminal_required");
            assert_eq!(terminal.text.contains("[a] approve"), room > 900);
        }
    }
}
