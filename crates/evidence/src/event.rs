//! The event of one record line: its kinds, its states and the order of its keys.

use serde_json::Value;

/// The version that every line carries in `v`.
pub const VERSION: u64 = 1;

/// The keys of a line, in the order the design gives. The writer and the reader both use this list.
pub const KEYS: [&str; 13] = [
    "v",
    "installation",
    "seq",
    "time",
    "corr",
    "kind",
    "component",
    "target",
    "action",
    "inputs",
    "outputs",
    "state",
    "prev",
];

/// What a line records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A check ran.
    Check,
    /// Written before an apply or reverse starts.
    Intent,
    /// Written after an apply or reverse ends.
    Outcome,
    /// The gateway or the helper refused a request.
    Refusal,
    /// An approver approved a plan.
    Approval,
    /// A saved state or a timer was created on a target.
    Placed,
    /// A saved state or a timer was removed from a target.
    Removed,
    /// An operator or an approver stopped the gateway or resumed it.
    Control,
}

impl Kind {
    const ALL: [Kind; 8] = [
        Kind::Check,
        Kind::Intent,
        Kind::Outcome,
        Kind::Refusal,
        Kind::Approval,
        Kind::Placed,
        Kind::Removed,
        Kind::Control,
    ];

    /// The name of the kind on the wire.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Check => "check",
            Kind::Intent => "intent",
            Kind::Outcome => "outcome",
            Kind::Refusal => "refusal",
            Kind::Approval => "approval",
            Kind::Placed => "placed",
            Kind::Removed => "removed",
            Kind::Control => "control",
        }
    }

    /// The kind with this wire name, if there is one.
    pub fn from_name(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == name)
    }

    /// Whether a line of this kind can carry this state.
    ///
    /// `check` and `outcome` take one of their four states. Every other kind takes none.
    pub fn allows(self, state: Option<State>) -> bool {
        match (self, state) {
            (
                Kind::Check,
                Some(State::Finding | State::Clean | State::NotChecked | State::CheckFailed),
            ) => true,
            (
                Kind::Outcome,
                Some(State::Applied | State::Reversed | State::Failed | State::Unknown),
            ) => true,
            (Kind::Check | Kind::Outcome, _) => false,
            (_, state) => state.is_none(),
        }
    }
}

/// The state of a `check` or an `outcome` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The check found the weakness.
    Finding,
    /// The check did not find the weakness.
    Clean,
    /// The check did not run on this target.
    NotChecked,
    /// The check could not finish.
    CheckFailed,
    /// The apply finished.
    Applied,
    /// The reverse finished.
    Reversed,
    /// The action failed.
    Failed,
    /// The result of the action is not known.
    Unknown,
}

impl State {
    const ALL: [State; 8] = [
        State::Finding,
        State::Clean,
        State::NotChecked,
        State::CheckFailed,
        State::Applied,
        State::Reversed,
        State::Failed,
        State::Unknown,
    ];

    /// The name of the state on the wire.
    pub fn name(self) -> &'static str {
        match self {
            State::Finding => "finding",
            State::Clean => "clean",
            State::NotChecked => "not_checked",
            State::CheckFailed => "check_failed",
            State::Applied => "applied",
            State::Reversed => "reversed",
            State::Failed => "failed",
            State::Unknown => "unknown",
        }
    }

    /// The state with this wire name, if there is one.
    pub fn from_name(name: &str) -> Option<State> {
        State::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// The fields of a line that the caller gives. The writer adds `v`, `seq` and `prev`.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// The installation that wrote the line.
    pub installation: String,
    /// The time of the event, as the caller writes it.
    pub time: String,
    /// The correlation id that joins the lines of one request, if any.
    pub corr: Option<String>,
    /// What the line records.
    pub kind: Kind,
    /// The component that wrote the line, if any.
    pub component: Option<String>,
    /// The target machine, if any.
    pub target: Option<String>,
    /// The action, if any.
    pub action: Option<String>,
    /// The inputs of the event.
    pub inputs: Value,
    /// The outputs of the event.
    pub outputs: Value,
    /// The state, for a `check` or an `outcome` line.
    pub state: Option<State>,
}

impl Event {
    /// The line for this event with `seq` and `prev`, without its line feed.
    ///
    /// The keys come in the order of [`KEYS`], with no whitespace between tokens. Each value is
    /// encoded with `serde_json`, so strings are escaped as JSON requires.
    pub fn to_line(&self, seq: u64, prev: &str) -> String {
        let opt = |s: &Option<String>| s.as_deref().map_or(Value::Null, Value::from);
        // The values in the order of KEYS.
        let values: [Value; 13] = [
            Value::from(VERSION),
            Value::from(self.installation.as_str()),
            Value::from(seq),
            Value::from(self.time.as_str()),
            opt(&self.corr),
            Value::from(self.kind.name()),
            opt(&self.component),
            opt(&self.target),
            opt(&self.action),
            self.inputs.clone(),
            self.outputs.clone(),
            self.state.map_or(Value::Null, |s| Value::from(s.name())),
            Value::from(prev),
        ];
        let mut line = String::from("{");
        for (i, (key, value)) in KEYS.iter().zip(values.iter()).enumerate() {
            if i > 0 {
                line.push(',');
            }
            line.push_str(&Value::from(*key).to_string());
            line.push(':');
            line.push_str(&value.to_string());
        }
        line.push('}');
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for k in Kind::ALL {
            assert_eq!(Kind::from_name(k.name()), Some(k));
        }
        for s in State::ALL {
            assert_eq!(State::from_name(s.name()), Some(s));
        }
        assert_eq!(Kind::from_name("Check"), None);
        assert_eq!(State::from_name("pending"), None);
    }

    #[test]
    fn allows_follows_the_table() {
        for s in State::ALL {
            let check = matches!(
                s,
                State::Finding | State::Clean | State::NotChecked | State::CheckFailed
            );
            assert_eq!(Kind::Check.allows(Some(s)), check);
            assert_eq!(Kind::Outcome.allows(Some(s)), !check);
            for k in [
                Kind::Intent,
                Kind::Refusal,
                Kind::Approval,
                Kind::Placed,
                Kind::Removed,
                Kind::Control,
            ] {
                assert!(!k.allows(Some(s)));
            }
        }
        assert!(!Kind::Check.allows(None));
        assert!(!Kind::Outcome.allows(None));
        assert!(Kind::Intent.allows(None));
        assert!(Kind::Removed.allows(None));
        assert!(Kind::Control.allows(None));
    }

    #[test]
    fn control_is_a_kind_with_no_state() {
        assert_eq!(Kind::Control.name(), "control");
        assert_eq!(Kind::from_name("control"), Some(Kind::Control));
        assert!(Kind::Control.allows(None));
        for s in State::ALL {
            assert!(!Kind::Control.allows(Some(s)), "{s:?}");
        }
    }

    #[test]
    fn to_line_escapes_strings() {
        let event = Event {
            installation: "a\"b\n".into(),
            time: "t".into(),
            corr: None,
            kind: Kind::Refusal,
            component: None,
            target: None,
            action: None,
            inputs: Value::Null,
            outputs: Value::from("x"),
            state: None,
        };
        assert_eq!(
            event.to_line(7, "p"),
            r#"{"v":1,"installation":"a\"b\n","seq":7,"time":"t","corr":null,"kind":"refusal","component":null,"target":null,"action":null,"inputs":null,"outputs":"x","state":null,"prev":"p"}"#
        );
    }
}
