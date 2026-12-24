//! import-stig: the mapping of one DISA STIG with every rule `unreviewed`, from the XCCDF file that
//! DISA publishes. "From XCCDF" of docs/designs/check_library_profiles.md describes it.
//!
//! The mapping holds the identifiers, the severity and the control numbers of each rule, and no
//! text of DISA. The command refuses a file with a part that it does not expect, so that no rule and
//! no control number is left out without a word.

use std::collections::BTreeSet;
use std::error::Error;
use std::path::Path;

use checks::mapping::{Mapping, valid_source_sha256, valid_source_url};
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

/// The `system` of an `ident` that holds a control correlation identifier.
const CCI_SYSTEM: &str = "http://cyber.mil/cci";
/// The `system` of an `ident` that holds an id of the rule in an older STIG. The mapping has no key
/// for it.
const LEGACY_SYSTEM: &str = "http://cyber.mil/legacy";
/// The most characters of a value that goes to the mapping.
const MAX_VALUE: usize = 300;

/// The arguments of the command.
pub struct Options<'a> {
    /// The XCCDF file.
    pub file: &'a str,
    /// The release that the caller expects, `V<n>R<n>`.
    pub version: &'a str,
    /// The address of the archive that holds the file.
    pub source_url: &'a str,
    /// The SHA-256 of that archive. The command has only the file, so it records this value.
    pub source_sha256: &'a str,
}

/// The text of the mapping, complete and checked.
pub fn run(options: &Options) -> Result<String, String> {
    check_source(options)?;
    let text = crate::read(Path::new(options.file))?;
    read_stig(&text)
        .and_then(|stig| mapping(stig, options))
        .map_err(|e| format!("{}: {e}", options.file))
}

/// Checks the two options that the file says nothing about, so that a refusal names the option and
/// not the file.
fn check_source(options: &Options) -> Result<(), String> {
    let (url, sha256) = ("--source-url", "--source-sha256");
    if !valid_source_url(&plain(url, options.source_url.to_string())?) {
        return Err(format!("{url} is not an https:// address"));
    }
    if !valid_source_sha256(&plain(sha256, options.source_sha256.to_string())?) {
        return Err(format!("{sha256} is not 64 lower-case hexadecimal digits"));
    }
    Ok(())
}

/// What the command reads from the file.
#[derive(Default)]
struct Stig {
    title: Option<String>,
    version: Option<String>,
    release_info: Option<String>,
    /// The ids of the groups that each profile selects.
    profiles: Vec<BTreeSet<String>>,
    groups: Vec<Group>,
}

struct Group {
    vuln_id: String,
    rule: Option<Rule>,
}

struct Rule {
    rule_id: String,
    severity: &'static str,
    id: Option<String>,
    cci: Vec<String>,
}

/// An element that the command reads.
#[derive(Clone, Copy)]
enum Place {
    Title,
    Version,
    PlainText,
    Profile,
    Select,
    Group,
    Rule,
    RuleVersion,
    Ident,
}

/// The element at the end of the path, when it is at the one place where the command reads it.
fn place(path: &[String]) -> Option<Place> {
    // One name more than the longest pattern, so a deeper element never matches.
    let names: Vec<&str> = path.iter().take(5).map(String::as_str).collect();
    match names[..] {
        ["Benchmark", "title"] => Some(Place::Title),
        ["Benchmark", "version"] => Some(Place::Version),
        ["Benchmark", "plain-text"] => Some(Place::PlainText),
        ["Benchmark", "Profile"] => Some(Place::Profile),
        ["Benchmark", "Profile", "select"] => Some(Place::Select),
        ["Benchmark", "Group"] => Some(Place::Group),
        ["Benchmark", "Group", "Rule"] => Some(Place::Rule),
        ["Benchmark", "Group", "Rule", "version"] => Some(Place::RuleVersion),
        ["Benchmark", "Group", "Rule", "ident"] => Some(Place::Ident),
        _ => None,
    }
}

/// Reads the whole file. A refusal names the byte where the refused part starts.
fn read_stig(text: &str) -> Result<Stig, String> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().expand_empty_elements = true;
    let mut walk = Walk::default();
    loop {
        let start = reader.buffer_position();
        let event = reader
            .read_event()
            .map_err(|e| format!("byte {}: {}", reader.error_position(), cause(&e)))?;
        if matches!(event, Event::Eof) {
            break;
        }
        walk.event(&event)
            .map_err(|e| format!("byte {start}: {e}"))?;
    }
    // quick-xml does not report an element that is still open.
    match walk.path.last() {
        Some(name) => Err(format!("the file ends inside {name:?}")),
        None if !walk.has_root => Err("the file has no Benchmark".to_string()),
        None => Ok(walk.stig),
    }
}

/// The text of an XML error on one line. The text of the error itself does not say what is wrong,
/// and that of its source can repeat a name of the file.
fn cause(error: &quick_xml::Error) -> String {
    let text = match error.source() {
        Some(source) => format!("{error}: {source}"),
        None => error.to_string(),
    };
    text.replace(char::is_control, " ")
}

/// The state of the reading.
#[derive(Default)]
struct Walk {
    stig: Stig,
    has_root: bool,
    /// The names of the open elements, with their prefixes.
    path: Vec<String>,
    /// The element whose text the command reads now, with the text so far.
    value: Option<(Place, String)>,
}

impl Walk {
    fn event(&mut self, event: &Event) -> Result<(), String> {
        match event {
            // The reader gives an empty element as a start and an end, so Empty never comes.
            Event::Start(element) | Event::Empty(element) => self.start(element),
            Event::End(_) => {
                // A value holds no element, so this is its own end.
                if let Some((place, text)) = self.value.take() {
                    self.store(place, text)?;
                }
                self.path.pop();
                Ok(())
            }
            // A comment splits a text into two events.
            Event::Text(text) => match &mut self.value {
                Some((_, value)) => {
                    value.push_str(text);
                    Ok(())
                }
                None if self.path.is_empty() && !text.trim().is_empty() => {
                    Err("text outside Benchmark".to_string())
                }
                None => Ok(()),
            },
            Event::CData(_) | Event::GeneralRef(_) => {
                if self.value.is_some() || self.path.is_empty() {
                    Err("an entity or a CDATA section, where only plain text can be".to_string())
                } else {
                    Ok(())
                }
            }
            // quick-xml does not expand its entities, which can hold rules.
            Event::DocType(_) => Err("a document type declaration".to_string()),
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) | Event::Eof => Ok(()),
        }
    }

    fn start(&mut self, element: &BytesStart) -> Result<(), String> {
        if self.value.is_some() {
            return Err("an element, where only plain text can be".to_string());
        }
        let name = element.name();
        if self.path.is_empty() {
            if self.has_root {
                return Err("a second root element".to_string());
            }
            if name.as_ref() != "Benchmark" {
                return Err("the root element is not Benchmark".to_string());
            }
            self.has_root = true;
        }
        self.path.push(name.as_ref().to_string());
        let Some(place) = place(&self.path) else {
            let local = name.local_name();
            return match local.as_ref() {
                "Group" | "Rule" | "ident" => Err(format!("{local} at an unknown place")),
                _ => Ok(()),
            };
        };
        match place {
            Place::Title | Place::Version | Place::RuleVersion => self.open(place),
            Place::PlainText => {
                if attribute(element, "id")?.as_deref() == Some("release-info") {
                    self.open(place);
                }
            }
            Place::Profile => self.stig.profiles.push(BTreeSet::new()),
            Place::Select => {
                let id = required(element, "idref")?;
                // The two forms of true in XML Schema. A group that is not selected is not expected.
                if !matches!(required(element, "selected")?.as_str(), "true" | "1") {
                    return Err("the selected of a select is not true or 1".to_string());
                }
                if let Some(profile) = self.stig.profiles.last_mut() {
                    profile.insert(id);
                }
            }
            Place::Group => self.stig.groups.push(Group {
                vuln_id: plain("the id of a Group", required(element, "id")?)?,
                rule: None,
            }),
            Place::Rule => {
                let rule = Rule {
                    rule_id: plain("the id of a Rule", required(element, "id")?)?,
                    severity: match required(element, "severity")?.as_str() {
                        "high" => "CAT I",
                        "medium" => "CAT II",
                        "low" => "CAT III",
                        _ => {
                            return Err(
                                "the severity of a Rule is not high, medium or low".to_string()
                            );
                        }
                    },
                    id: None,
                    cci: Vec::new(),
                };
                if let Some(group) = self.stig.groups.last_mut() {
                    set_once("Rule", &mut group.rule, rule)?;
                }
            }
            Place::Ident => match required(element, "system")?.as_str() {
                CCI_SYSTEM => self.open(place),
                LEGACY_SYSTEM => {}
                // Another system can hide a control number.
                _ => {
                    return Err(format!(
                        "the system of an ident is not {CCI_SYSTEM} or {LEGACY_SYSTEM}"
                    ));
                }
            },
        }
        Ok(())
    }

    /// Starts to read the text of an element.
    fn open(&mut self, place: Place) {
        self.value = Some((place, String::new()));
    }

    /// Keeps the text of an element that ended.
    fn store(&mut self, place: Place, text: String) -> Result<(), String> {
        let rule = self.stig.groups.last_mut().and_then(|g| g.rule.as_mut());
        match (place, rule) {
            (Place::Title, _) => set_once("title", &mut self.stig.title, text),
            (Place::Version, _) => set_once("version", &mut self.stig.version, text),
            (Place::PlainText, _) => set_once("release-info", &mut self.stig.release_info, text),
            (Place::RuleVersion, Some(rule)) => {
                let id = plain("the version of a Rule", text)?;
                set_once("version", &mut rule.id, id)
            }
            (Place::Ident, Some(rule)) => {
                rule.cci.push(plain("an ident", text)?);
                Ok(())
            }
            _ => Err("a value outside a Rule".to_string()),
        }
    }
}

/// Fills a slot that takes one value.
fn set_once<T>(name: &str, slot: &mut Option<T>, value: T) -> Result<(), String> {
    match slot.replace(value) {
        Some(_) => Err(format!("a second {name}, where only one can be")),
        None => Ok(()),
    }
}

/// The value of an attribute. Every attribute of the element is read, so a duplicate is an error.
fn attribute(element: &BytesStart, name: &str) -> Result<Option<String>, String> {
    let mut found = None;
    for attribute in element.attributes() {
        let attribute = attribute.map_err(|e| cause(&e.into()))?;
        if attribute.key.as_ref() != name {
            continue;
        }
        if attribute.value.contains('&') {
            return Err(format!("the attribute {name} holds an entity"));
        }
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|e| cause(&e))?;
        found = Some(value.into_owned());
    }
    Ok(found)
}

fn required(element: &BytesStart, name: &str) -> Result<String, String> {
    attribute(element, name)?.ok_or_else(|| format!("{} without {name}", element.local_name()))
}

/// The value, when plain quotes around it give a TOML string with the same text. The message does
/// not repeat it.
fn plain(name: &str, value: String) -> Result<String, String> {
    let valid = (1..=MAX_VALUE).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_graphic() && c != b'"' && c != b'\\');
    if valid {
        Ok(value)
    } else {
        Err(format!(
            "{name} is not 1 to {MAX_VALUE} printable ASCII characters without a blank, a quote and a backslash"
        ))
    }
}

/// The release in the title of a STIG for Ubuntu, such as `24.04`.
fn release(title: &str) -> Option<&str> {
    let release = title
        .strip_prefix("Canonical Ubuntu ")?
        .strip_suffix(" LTS Security Technical Implementation Guide")?;
    let two_digits = |s: &str| s.len() == 2 && s.bytes().all(|c| c.is_ascii_digit());
    let (year, month) = release.split_once('.')?;
    (two_digits(year) && two_digits(month)).then_some(release)
}

/// The mapping of the file. Its form is checked by the reader of the mapping files.
fn mapping(stig: Stig, options: &Options) -> Result<String, String> {
    let title = stig.title.ok_or("Benchmark has no title")?;
    let release =
        release(&title).ok_or("the title is not that of a STIG for an LTS release of Ubuntu")?;
    let version = stig.version.ok_or("Benchmark has no version")?;
    let number = stig
        .release_info
        .as_deref()
        .and_then(|info| info.strip_prefix("Release: ")?.split_once(' '))
        .map(|(number, _)| number)
        .ok_or("Benchmark has no plain-text release-info that starts with a release number")?;
    let version = plain("the version of the file", format!("V{version}R{number}"))?;
    if version != options.version {
        return Err(format!(
            "the file is {version}, which --version does not say"
        ));
    }
    // run has checked both.
    let (source_url, source_sha256) = (options.source_url, options.source_sha256);

    // DISA's profiles name every group, so they show a group that was cut out.
    let groups: BTreeSet<String> = stig.groups.iter().map(|g| g.vuln_id.clone()).collect();
    if stig.profiles.is_empty() {
        return Err("Benchmark has no Profile".to_string());
    }
    for profile in &stig.profiles {
        if let Some(id) = profile.symmetric_difference(&groups).next() {
            return Err(format!(
                "{id:?} is not both a Group and a select of every Profile"
            ));
        }
    }

    let short = format!("stig-ubuntu-{release}-{version}").to_ascii_lowercase();
    let mut text = format!(
        "benchmark = \"Canonical Ubuntu {release} LTS STIG\"\n\
         short = \"{short}\"\n\
         version = \"{version}\"\n\
         distribution = \"ubuntu {release}\"\n\
         source_url = \"{source_url}\"\n\
         source_sha256 = \"{source_sha256}\"\n"
    );
    for Group { vuln_id, rule } in stig.groups {
        let rule = rule.ok_or_else(|| format!("{vuln_id}: the Group has no Rule"))?;
        let id = rule
            .id
            .ok_or_else(|| format!("{vuln_id}: the Rule has no version"))?;
        if rule.cci.is_empty() {
            return Err(format!("{vuln_id}: the Rule has no CCI"));
        }
        text.push_str(&format!(
            "\n[[item]]\n\
             id = \"{id}\"\n\
             vuln_id = \"{vuln_id}\"\n\
             rule_id = \"{}\"\n\
             severity = \"{}\"\n\
             cci = [\"{}\"]\n\
             status = \"unreviewed\"\n",
            rule.rule_id,
            rule.severity,
            rule.cci.join("\", \""),
        ));
    }
    Mapping::parse(&format!("{short}.toml"), &text).map_err(|e| e.to_string())?;
    Ok(text)
}
