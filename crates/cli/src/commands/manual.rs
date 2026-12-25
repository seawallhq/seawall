//! `fix manual <plan>`: prints the commands with which a person makes the change of a plan, and takes
//! it back, without Seawall.
//!
//! It asks the gateway for the plan with `plan_show`, which changes nothing, and checks the block as
//! `fix approve` does. The commands come from `protocol::by_hand`. It needs no key and no terminal,
//! and it approves nothing.
//!
//! Exit codes: 0 when it printed the commands. 1 otherwise.

use std::path::Path;

use protocol::by_hand::ByHand;
use serde_json::{Value, json};

use super::approve::plan_show;
use crate::output::Outcome;

pub(crate) fn manual(socket: &Path, plan: &str) -> Outcome {
    let shown = match plan_show(socket, plan, "fix manual") {
        Ok(shown) => shown,
        Err(outcome) => return outcome,
    };
    let by_hand = match ByHand::new(&shown.block) {
        Ok(by_hand) => by_hand,
        Err(why) => {
            let detail = format!("plan {plan} has no commands: {why}");
            return Outcome::failure("bad_response", detail, None);
        }
    };
    let differences: Vec<&str> = by_hand.differences.iter().map(|d| d.sentence()).collect();
    let part = |part: &protocol::by_hand::Part| {
        json!({
            "kind": part.kind.word(),
            "number": part.number,
            "sentences": part.sentences,
            "commands": part.commands,
        })
    };
    let parts: Vec<Value> = by_hand.parts.iter().map(part).collect();
    Outcome::success(
        vec![
            ("plan_id", Value::from(by_hand.plan_id.as_str())),
            ("target", Value::from(by_hand.target.as_str())),
            ("title", Value::from(by_hand.title.as_str())),
            ("not_after", Value::from(by_hand.not_after.as_str())),
            ("warning", Value::from(by_hand.warning.as_str())),
            ("why", Value::from(by_hand.why)),
            ("worst_effect", Value::from(by_hand.worst_effect)),
            ("rights", Value::from(by_hand.rights)),
            ("differences", Value::from(differences)),
            ("parts", Value::Array(parts)),
        ],
        by_hand.text().lines().map(str::to_string).collect(),
        None,
    )
}
