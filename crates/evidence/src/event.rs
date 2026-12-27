//! The event of one record line: its kinds, its states and the order of its keys.

use serde_json::Value;

/// The version of new events, which the writer writes in `v`.
pub const VERSION: u64 = 5;

/// The lowest version that the reader accepts. Each line is checked under its own version, from
/// `MIN_VERSION` to [`VERSION`].
pub const MIN_VERSION: u64 = 1;

/// The reasons of version 2 in `outputs.reason`, each once. docs/evidence-schema.md lists them
/// with the kinds that carry them. The reader does not check `outputs`, so this list is the
/// contract that the later writers of the record follow.
pub const REASONS: [&str; 43] = [
    "requirement_not_met",
    "no_checks_for_distribution",
    "scan_incomplete",
    "owner_lookup_failed",
    "deadline",
    "helper_too_old",
    "read_failed",
    "cannot_tell",
    "unexpected_value",
    "release_unknown",
    "clock_too_early",
    "fix_not_yet_available",
    "profile_invalid",
    "no_advisory_data",
    "advisory_data_stale",
    "run_stopped",
    "stopped",
    "plan_expired",
    "signature_missing",
    "plan_malformed",
    "plan_mismatch",
    "host_key_mismatch",
    "approvers_file_invalid",
    "key_unknown",
    "key_not_yours",
    "key_revoked",
    "signature_invalid",
    "recipe_mismatch",
    "plan_replayed",
    "plan_in_use",
    "not_allowed_here",
    "allow_file_invalid",
    "busy",
    "port_lost",
    "unit_lost",
    "value_differs",
    "advisory_parse_failed",
    "unknown_check",
    "unknown_item",
    "exception_invalid",
    "profile_unknown",
    "run_in_progress",
    "run_id_failed",
];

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
    /// A run of checks started, completed or stopped. Version 2.
    Run,
    /// The gateway read a fact on a target. Version 2.
    Read,
    /// An approver added or removed an exception. Version 2.
    Exception,
    /// The gateway imported advisory data. Version 2.
    DataImport,
    /// The gateway made the token of an ownership proof, or a proof check of a domain ran.
    /// Version 3.
    Proof,
    /// A run found, changed or lost a host of a domain. Version 3.
    Discovery,
    /// A call to a model ended, or the model service refused it. Version 4.
    ModelCall,
    /// A draft of a check file was stored. Version 4.
    Draft,
    /// An approver withdrew an approved check file. Version 4.
    Withdrawal,
    /// An evaluation of a model ended. Version 4.
    Evaluation,
    /// An approver declined a plan. Version 5.
    Decline,
}

impl Kind {
    const ALL: [Kind; 19] = [
        Kind::Check,
        Kind::Intent,
        Kind::Outcome,
        Kind::Refusal,
        Kind::Approval,
        Kind::Placed,
        Kind::Removed,
        Kind::Control,
        Kind::Run,
        Kind::Read,
        Kind::Exception,
        Kind::DataImport,
        Kind::Proof,
        Kind::Discovery,
        Kind::ModelCall,
        Kind::Draft,
        Kind::Withdrawal,
        Kind::Evaluation,
        Kind::Decline,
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
            Kind::Run => "run",
            Kind::Read => "read",
            Kind::Exception => "exception",
            Kind::DataImport => "data_import",
            Kind::Proof => "proof",
            Kind::Discovery => "discovery",
            Kind::ModelCall => "model_call",
            Kind::Draft => "draft",
            Kind::Withdrawal => "withdrawal",
            Kind::Evaluation => "evaluation",
            Kind::Decline => "decline",
        }
    }

    /// The kind with this wire name, if there is one.
    pub fn from_name(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == name)
    }

    /// Whether this kind exists in this version of the record.
    ///
    /// Each version keeps the kinds of the version before it. The eight kinds of version 1 exist
    /// in every version, `run`, `read`, `exception` and `data_import` from version 2 on, `proof`
    /// and `discovery` from version 3 on, `model_call`, `draft`, `withdrawal` and `evaluation`
    /// from version 4 on, and `decline` from version 5 on. No kind exists in a version outside
    /// [`MIN_VERSION`] to [`VERSION`].
    pub fn exists_in(self, version: u64) -> bool {
        let first = match self {
            Kind::Run | Kind::Read | Kind::Exception | Kind::DataImport => 2,
            Kind::Proof | Kind::Discovery => 3,
            Kind::ModelCall | Kind::Draft | Kind::Withdrawal | Kind::Evaluation => 4,
            Kind::Decline => 5,
            _ => MIN_VERSION,
        };
        (first..=VERSION).contains(&version)
    }

    /// Whether a line of this kind and this version can carry this state.
    ///
    /// `check` takes one of its four states. `outcome` takes one of its four states in version
    /// 1, also `not_started`, `watch_passed` or `watch_failed` from version 2 on, and also
    /// `completed` or `stopped` from version 3 on. `proof` takes `proved`, `not_proved` or none.
    /// `model_call`, from version 4 on, takes `answered`, `failed` or `refused`. Every other kind
    /// takes none. A kind that does not exist in the version allows nothing.
    pub fn allows(self, version: u64, state: Option<State>) -> bool {
        if !self.exists_in(version) {
            return false;
        }
        match (self, state) {
            (
                Kind::Check,
                Some(State::Finding | State::Clean | State::NotChecked | State::CheckFailed),
            ) => true,
            (
                Kind::Outcome,
                Some(State::Applied | State::Reversed | State::Failed | State::Unknown),
            ) => true,
            (Kind::Outcome, Some(State::NotStarted | State::WatchPassed | State::WatchFailed)) => {
                version >= 2
            }
            (Kind::Outcome, Some(State::Completed | State::Stopped)) => version >= 3,
            (Kind::Proof, Some(State::Proved | State::NotProved)) => true,
            (Kind::ModelCall, Some(State::Answered | State::Failed | State::Refused)) => true,
            (Kind::Check | Kind::Outcome | Kind::ModelCall, _) => false,
            (_, state) => state.is_none(),
        }
    }
}

/// The state of a `check`, an `outcome`, a `proof` or a `model_call` line.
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
    /// The action or the call to a model failed.
    Failed,
    /// The result of the action is not known.
    Unknown,
    /// The action did not start. Version 2.
    NotStarted,
    /// The watch period after an apply passed. Version 2.
    WatchPassed,
    /// The watch period after an apply failed. Version 2.
    WatchFailed,
    /// The proof check found the token of the domain. Version 3.
    Proved,
    /// The proof check did not find the token of the domain. Version 3.
    NotProved,
    /// The run tried all its work. Version 3.
    Completed,
    /// The run was stopped before its end. Version 3.
    Stopped,
    /// The model answered the call. Version 4.
    Answered,
    /// The model service refused the call. Version 4.
    Refused,
}

impl State {
    const ALL: [State; 17] = [
        State::Finding,
        State::Clean,
        State::NotChecked,
        State::CheckFailed,
        State::Applied,
        State::Reversed,
        State::Failed,
        State::Unknown,
        State::NotStarted,
        State::WatchPassed,
        State::WatchFailed,
        State::Proved,
        State::NotProved,
        State::Completed,
        State::Stopped,
        State::Answered,
        State::Refused,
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
            State::NotStarted => "not_started",
            State::WatchPassed => "watch_passed",
            State::WatchFailed => "watch_failed",
            State::Proved => "proved",
            State::NotProved => "not_proved",
            State::Completed => "completed",
            State::Stopped => "stopped",
            State::Answered => "answered",
            State::Refused => "refused",
        }
    }

    /// The state with this wire name, if there is one.
    pub fn from_name(name: &str) -> Option<State> {
        State::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// The fields of a line that the caller gives. The writer adds `seq` and `prev`.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// The version of the line, written in `v`: [`VERSION`] for a new event, and the line's own
    /// `v` for an event that the reader parsed.
    pub version: u64,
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
    /// The state, for a `check`, an `outcome`, a `proof` or a `model_call` line.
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
            Value::from(self.version),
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
        assert_eq!(Kind::DataImport.name(), "data_import");
        assert_eq!(State::from_name("watch_failed"), Some(State::WatchFailed));
        assert_eq!(Kind::from_name("discovery"), Some(Kind::Discovery));
        assert_eq!(State::from_name("not_proved"), Some(State::NotProved));
        assert_eq!(Kind::from_name("model_call"), Some(Kind::ModelCall));
        assert_eq!(State::from_name("answered"), Some(State::Answered));
        assert_eq!(State::from_name("refused"), Some(State::Refused));
    }

    #[test]
    fn exists_in_follows_the_versions() {
        for k in Kind::ALL {
            let v2 = matches!(
                k,
                Kind::Run | Kind::Read | Kind::Exception | Kind::DataImport
            );
            let v3 = matches!(k, Kind::Proof | Kind::Discovery);
            let v4 = matches!(
                k,
                Kind::ModelCall | Kind::Draft | Kind::Withdrawal | Kind::Evaluation
            );
            let v5 = k == Kind::Decline;
            assert!(!k.exists_in(0), "{k:?}");
            assert_eq!(k.exists_in(1), !v2 && !v3 && !v4 && !v5, "{k:?}");
            assert_eq!(k.exists_in(2), !v3 && !v4 && !v5, "{k:?}");
            assert_eq!(k.exists_in(3), !v4 && !v5, "{k:?}");
            assert_eq!(k.exists_in(4), !v5, "{k:?}");
            assert!(k.exists_in(5), "{k:?}");
            assert!(!k.exists_in(6), "{k:?}");
        }
    }

    #[test]
    fn reasons_are_unique() {
        for (i, r) in REASONS.iter().enumerate() {
            assert!(!REASONS[..i].contains(r), "{r} is listed twice");
        }
    }

    #[test]
    fn allows_follows_the_table() {
        let check_states = [
            State::Finding,
            State::Clean,
            State::NotChecked,
            State::CheckFailed,
        ];
        let v1_outcome = [
            State::Applied,
            State::Reversed,
            State::Failed,
            State::Unknown,
        ];
        let v2_outcome = [State::NotStarted, State::WatchPassed, State::WatchFailed];
        let v3_outcome = [State::Completed, State::Stopped];
        let proof_states = [State::Proved, State::NotProved];
        let model_call_states = [State::Answered, State::Failed, State::Refused];
        for version in [1, 2, 3, 4, 5] {
            for s in State::ALL {
                assert_eq!(
                    Kind::Check.allows(version, Some(s)),
                    check_states.contains(&s)
                );
                assert_eq!(
                    Kind::Outcome.allows(version, Some(s)),
                    v1_outcome.contains(&s)
                        || (version >= 2 && v2_outcome.contains(&s))
                        || (version >= 3 && v3_outcome.contains(&s)),
                    "{s:?} in version {version}"
                );
                assert_eq!(
                    Kind::Proof.allows(version, Some(s)),
                    version >= 3 && proof_states.contains(&s),
                    "{s:?} in version {version}"
                );
                assert_eq!(
                    Kind::ModelCall.allows(version, Some(s)),
                    version >= 4 && model_call_states.contains(&s),
                    "{s:?} in version {version}"
                );
                for k in Kind::ALL {
                    if !matches!(
                        k,
                        Kind::Check | Kind::Outcome | Kind::Proof | Kind::ModelCall
                    ) {
                        assert!(!k.allows(version, Some(s)), "{k:?} {s:?}");
                    }
                }
            }
            assert!(!Kind::Check.allows(version, None));
            assert!(!Kind::Outcome.allows(version, None));
            assert!(!Kind::ModelCall.allows(version, None));
            assert!(Kind::Intent.allows(version, None));
            assert!(Kind::Removed.allows(version, None));
            assert!(Kind::Control.allows(version, None));
        }
        for k in [Kind::Run, Kind::Read, Kind::Exception, Kind::DataImport] {
            assert!(!k.allows(1, None), "{k:?}");
            assert!(k.allows(2, None), "{k:?}");
            assert!(k.allows(3, None), "{k:?}");
            assert!(k.allows(4, None), "{k:?}");
        }
        for k in [Kind::Proof, Kind::Discovery] {
            assert!(!k.allows(1, None), "{k:?}");
            assert!(!k.allows(2, None), "{k:?}");
            assert!(k.allows(3, None), "{k:?}");
            assert!(k.allows(4, None), "{k:?}");
        }
        for k in [Kind::Draft, Kind::Withdrawal, Kind::Evaluation] {
            for version in [1, 2, 3] {
                assert!(!k.allows(version, None), "{k:?}");
            }
            assert!(k.allows(4, None), "{k:?}");
        }
        assert!(!Kind::Decline.allows(4, None));
        assert!(Kind::Decline.allows(5, None));
        for version in [0, 6] {
            for k in Kind::ALL {
                assert!(!k.allows(version, None), "{k:?}");
                for s in State::ALL {
                    assert!(!k.allows(version, Some(s)), "{k:?} {s:?}");
                }
            }
        }
    }

    #[test]
    fn control_is_a_kind_with_no_state() {
        assert_eq!(Kind::Control.name(), "control");
        assert_eq!(Kind::from_name("control"), Some(Kind::Control));
        for version in [1, 2, 3, 4, 5] {
            assert!(Kind::Control.allows(version, None));
            for s in State::ALL {
                assert!(!Kind::Control.allows(version, Some(s)), "{s:?}");
            }
        }
    }

    #[test]
    fn to_line_escapes_strings() {
        let mut event = Event {
            version: VERSION,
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
            r#"{"v":5,"installation":"a\"b\n","seq":7,"time":"t","corr":null,"kind":"refusal","component":null,"target":null,"action":null,"inputs":null,"outputs":"x","state":null,"prev":"p"}"#
        );
        // Each event writes its own version.
        event.version = 1;
        assert!(event.to_line(7, "p").starts_with(r#"{"v":1,"#));
    }
}
