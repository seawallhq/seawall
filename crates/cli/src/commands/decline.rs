//! `fix decline <plan>`: a person ends a pending plan. The plan can then never run, and the record gets a
//! `decline` line with the person and the reason. The answer `d` of `fix approve` does the same with
//! [`ask_and_send`]. The design is docs/designs/seawall.md, "CUJ 2: Approve and apply a reversible
//! fix".
//!
//! It needs a terminal as `fix approve` does (`terminal_required`), and no key, because nothing is
//! signed. It shows the screen of the plan, asks for the reason and sends `fix_decline`. There is no
//! option for the reason and none that skips the question. The gateway decides who may decline.
//!
//! It prints the commands by hand only after the gateway confirmed the decline: a plan that can still
//! run would take the change by hand as the earlier state. The request has the SHA-256 of that text,
//! which `fix manual` prints again for the declined plan.
//!
//! Exit codes: 0 when the plan is declined, also when it was declined before. 1 otherwise.

use std::io::{self, IsTerminal};
use std::path::Path;

use protocol::by_hand::wrapped;
use serde_json::Value;

use super::approve::{Shown, plan_show, sha256_hex};
use super::fix::{MAX_RESPONSE, REQUEST_HINT};
use super::screen::{self, Terminal, Tty};
use crate::gateway::{Limits, ask_map, request, response_fingerprint, str_of};
use crate::output::Outcome;

/// `fix_decline` writes one line and calls no target.
const FIX_DECLINE_LIMITS: Limits = Limits {
    read_timeout: std::time::Duration::from_secs(60),
    max_response: MAX_RESPONSE,
    timeout_hint: REQUEST_HINT,
};

fn terminal_required(why: &str) -> Outcome {
    Outcome::failure(
        "terminal_required",
        format!(
            "{why}: a person runs this command, reads the plan and answers on the terminal. This \
             command declined nothing"
        ),
        None,
    )
}

/// The text for a plan that the gateway does not hold. An earlier run with a lost answer can have
/// declined it, so the text speaks of this command only.
fn unknown_plan(plan: &str) -> String {
    format!(
        "This command declined nothing, because the gateway holds no plan {plan} that waits for an \
         answer, for example after its restart. It can never be approved."
    )
}

/// The text for a refusal of `fix_decline`, and for an answer that did not come. Only a plan that can
/// still run is said to be open until its end, `until`.
fn not_declined(error: &str, plan: &str, until: &str) -> String {
    match error {
        "plan_not_pending" => {
            "Nothing was declined, because the plan no longer waits for an answer. \
                               Another approver can have approved or declined it."
                .to_string()
        }
        "plan_expired" => {
            "Nothing was declined, because the plan has expired. It can never be approved."
                .to_string()
        }
        "unknown_plan" => unknown_plan(plan),
        "not_allowed" => format!(
            "Nothing was declined, because only an approver can decline a plan. The plan can still \
             be approved until {until}. Ask an approver to run seawall fix decline {plan}."
        ),
        "unknown_operation" => format!(
            "Nothing was declined, because this gateway is older and does not know the decline. The \
             plan can still be approved until {until}. Tell the other approvers not to approve it."
        ),
        _ => format!(
            "The gateway did not confirm the decline, so the plan can still be approved until \
             {until}. Run seawall fix decline {plan} again."
        ),
    }
}

/// The error and the text for a plan in a state in which the command sends nothing.
fn not_sent(state: &str, plan: &str) -> (&'static str, String) {
    if state == "declining" {
        let text = format!(
            "This command sent nothing, because the gateway is writing another decline of plan {plan} \
             now. Run seawall fix decline {plan} again to see the result."
        );
        return ("not_declined", text);
    }
    let text = format!(
        "This command sent nothing, because the state of plan {plan} is {state}. Only a pending plan \
         can be declined."
    );
    ("plan_not_pending", text)
}

/// Asks for the reason of a pending plan, sends `fix_decline`, and prints the commands by hand when the
/// gateway confirmed it. Gives the fingerprint of the answer. An error is the outcome of the command,
/// and then no commands are printed.
pub(super) fn ask_and_send(
    terminal: &mut impl Terminal,
    socket: &Path,
    shown: &Shown,
) -> Result<Option<String>, Outcome> {
    let broken = |e: io::Error| terminal_required(&format!("the terminal failed: {e}"));
    let Some(reason) = screen::ask_reason(terminal).map_err(broken)? else {
        return Err(Outcome::failure(
            "not_declined",
            "Nothing was declined. The plan still waits for an answer.".into(),
            None,
        ));
    };
    let plan = shown.block.plan_id.as_str();
    let commands = shown.by_hand.clone().declined().text();
    let request = request(
        "fix_decline",
        vec![
            ("plan_id", Value::from(plan)),
            ("reason", reason.map_or(Value::Null, Value::from)),
            (
                "commands_sha256",
                Value::from(sha256_hex(commands.as_bytes())),
            ),
        ],
    );
    let until = &shown.by_hand.not_after;
    // No answer, or none of the right form.
    let lost = |outcome: Outcome| {
        let (error, detail) = ["error", "detail"]
            .map(|k| str_of(outcome.json.get(k)))
            .into();
        let text = not_declined(error, plan, until);
        Outcome::failure(error, format!("{detail}. {text}"), outcome.fingerprint)
    };
    let answer = ask_map(socket, request, &FIX_DECLINE_LIMITS).map_err(lost)?;
    let fingerprint = response_fingerprint(&answer);
    if answer.get("ok") == Some(&Value::Bool(false)) {
        let error = str_of(answer.get("error"));
        return Err(Outcome::failure(
            error,
            not_declined(error, plan, until),
            fingerprint,
        ));
    }
    let same = |key: &str, value: &str| answer.get(key).and_then(Value::as_str) == Some(value);
    if !same("plan_id", plan) || !same("state", "declined") {
        let detail = format!("the answer does not say that plan {plan} is declined");
        return Err(lost(Outcome::failure("bad_response", detail, fingerprint)));
    }
    let text = format!(
        "Declined. Seawall changed nothing on {} with this plan, and this plan can never run. The \
         finding stays open until a check sees the new value.",
        shown.block.target
    );
    print(terminal, &text, &commands);
    Ok(fingerprint)
}

/// The text and the commands of a declined plan. The plan is declined whatever the terminal does, and
/// `fix manual` prints the commands again, so a failed write changes nothing.
fn print(terminal: &mut impl Terminal, text: &str, commands: &str) {
    let _ = terminal.write(&format!("\n{}\n{commands}", wrapped(text, "", "")));
}

/// `fix decline <plan>`. The terminal comes before every request.
pub(crate) fn decline(socket: &Path, plan: &str) -> Outcome {
    if !io::stdin().is_terminal() {
        return terminal_required("standard input is not a terminal");
    }
    let mut tty = match Tty::open() {
        Ok(tty) => tty,
        Err(e) => return terminal_required(&format!("/dev/tty does not open: {e}")),
    };
    let (shown, state) = match plan_show(socket, plan, "fix decline") {
        Ok(shown) => shown,
        Err(outcome) if outcome.json["error"] == "unknown_plan" => {
            return Outcome::failure("unknown_plan", unknown_plan(plan), outcome.fingerprint);
        }
        Err(outcome) => return outcome,
    };
    let fingerprint = match state.as_str() {
        "pending" => {
            let screen = format!("\n{}", screen::render(&shown.entries()));
            if let Err(e) = tty.write(&screen) {
                return terminal_required(&format!("the terminal failed: {e}"));
            }
            match ask_and_send(&mut tty, socket, &shown) {
                Ok(fingerprint) => fingerprint,
                Err(outcome) => return outcome,
            }
        }
        "declined" => {
            let text = format!(
                "Plan {plan} is declined already and can never run. This command sent nothing."
            );
            print(&mut tty, &text, &shown.by_hand.clone().declined().text());
            None
        }
        state => {
            let (error, text) = not_sent(state, plan);
            return Outcome::failure(error, text, None);
        }
    };
    let target = shown.block.target.as_str();
    Outcome::success(
        vec![
            ("plan_id", Value::from(plan)),
            ("target", Value::from(target)),
            ("state", Value::from("declined")),
        ],
        vec![
            format!("plan: {plan}"),
            format!("target: {target}"),
            "state: declined".to_string(),
        ],
        fingerprint,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether a text says that the plan can still be approved, that it never can, and whether it says
    /// to run the command again.
    #[test]
    fn each_refusal_says_what_is_left_of_the_plan() {
        let until = "2026-12-23T00:26:40Z";
        for (error, open, dead, again) in [
            ("plan_not_pending", false, false, false),
            ("plan_expired", false, true, false),
            ("unknown_plan", false, true, false),
            // The other approver runs it.
            ("not_allowed", true, false, true),
            ("unknown_operation", true, false, false),
            ("record_failed", true, false, true),
            ("gateway_unreachable", true, false, true),
        ] {
            let text = not_declined(error, "p1", until);
            let open_text = format!("can still be approved until {until}.");
            assert_eq!(text.contains(&open_text), open, "{error}: {text}");
            assert_eq!(
                text.contains("can never be approved"),
                dead,
                "{error}: {text}"
            );
            assert_eq!(
                text.contains("seawall fix decline p1"),
                again,
                "{error}: {text}"
            );
            let confirmed = !text.contains("did not confirm");
            let known = !matches!(error, "record_failed" | "gateway_unreachable");
            assert_eq!(confirmed, known, "{error}: {text}");
        }
    }

    #[test]
    fn each_state_that_sends_nothing_has_its_text() {
        let (error, text) = not_sent("declining", "p1");
        assert_eq!(error, "not_declined");
        assert!(text.contains("Run seawall fix decline p1 again"), "{text}");
        let (error, text) = not_sent("applied", "p1");
        assert_eq!(error, "plan_not_pending");
        assert!(text.contains("is applied. Only a pending plan"), "{text}");
    }
}
