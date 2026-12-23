//! The body of a call and the answer to it: one chat completions request and its reply, as JSON.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;

use checks::draft::Triple;
use serde::de::{DeserializeOwned, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;

use crate::config::{LocalRoute, valid_model};
use crate::filter::Filtered;
use crate::pseudonym::Pseudonyms;
use crate::schema::{self, AnswerError, FORM, Form};
use crate::templates::DRAFT_CHECK;
use crate::{Reason, parse_object};

/// Everything that a caller can put into a prompt. The instructions and the form of the answer are
/// built in.
#[derive(Debug, Clone, Copy)]
pub struct Inputs<'a> {
    /// The name that the runtime serves.
    pub model: &'a str,
    pub max_output_tokens: u32,
    /// The stand-in names for the target fields of a task. `draft_check` has no target field, so
    /// they change nothing in its prompt.
    pub pseudonyms: &'a Pseudonyms,
    pub advisory: Filtered<'a>,
}

/// The request. Its field order is the key order of the body.
#[derive(Serialize)]
struct Body<'a> {
    model: &'a str,
    max_tokens: u32,
    messages: [Message<'a>; 2],
    response_format: ResponseFormat,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Serialize)]
struct ResponseFormat {
    #[serde(rename = "type")]
    kind: &'static str,
    json_schema: NamedForm,
}

#[derive(Serialize)]
struct NamedForm {
    name: &'static str,
    strict: bool,
    schema: Form,
}

/// Builds the body of a `draft_check` call. The same inputs always give the same bytes.
///
/// The body has any length. The caller refuses one over [`crate::wire::MAX_PROMPT`].
pub fn build(inputs: &Inputs) -> Vec<u8> {
    let Inputs {
        model,
        max_output_tokens,
        pseudonyms: _,
        advisory,
    } = *inputs;
    let body = Body {
        model,
        max_tokens: max_output_tokens,
        messages: [
            Message {
                role: "system",
                content: DRAFT_CHECK,
            },
            Message {
                role: "user",
                content: advisory.as_str(),
            },
        ],
        response_format: ResponseFormat {
            kind: "json_schema",
            json_schema: NamedForm {
                name: "draft_check",
                strict: true,
                schema: FORM,
            },
        },
    };
    serde_json::to_vec(&body).expect("texts, numbers and fixed keys are always valid JSON")
}

/// What an answer holds. Each value stands for itself: a bad one changes no other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The entries of the answer, in its order. The list is empty when the advisory names no
    /// supported package. The package names and the versions are untrusted text until
    /// [`checks::draft::render`] has checked them.
    pub packages: Result<Vec<Triple>, AnswerError>,
    /// The tokens of the prompt, as the runtime counts them. `None` without a valid count.
    pub input_tokens: Option<u64>,
    /// The tokens of the output, as the runtime counts them. `None` without a valid count.
    pub output_tokens: Option<u64>,
    /// The model that the runtime reports, which proves nothing. `None` without a valid name.
    pub model: Option<String>,
}

/// Reads the reply of the runtime. The reply can have other keys, but the text of its first choice
/// has exactly the form of [`schema::read`].
pub fn parse(reply: &[u8]) -> Answer {
    let reply: Members = parse_object(reply).unwrap_or_default();
    let usage: Members = reply.read("usage").unwrap_or_default();
    Answer {
        packages: content(&reply)
            .ok_or(AnswerError::BadOutput)
            .and_then(|text| schema::read(&text)),
        input_tokens: usage.read("prompt_tokens"),
        output_tokens: usage.read("completion_tokens"),
        model: reply
            .read("model")
            .filter(|name: &String| valid_model(name)),
    }
}

/// The text of the first choice.
fn content(reply: &Members) -> Option<String> {
    let choices: Vec<Box<RawValue>> = reply.read("choices")?;
    let choice: Members = serde_json::from_str(choices.first()?.get()).ok()?;
    let message: Members = choice.read("message")?;
    message.read("content")
}

/// The keys of one JSON object, each with the JSON text of its value. No value is read before it is
/// asked for, so a bad value does not fail the object. A key that is there twice has no value.
#[derive(Default)]
struct Members(BTreeMap<String, Option<Box<RawValue>>>);

impl Members {
    /// The value of a key. `None` when it is missing, doubled or of another type.
    fn read<T: DeserializeOwned>(&self, key: &str) -> Option<T> {
        serde_json::from_str(self.0.get(key)?.as_ref()?.get()).ok()
    }
}

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MembersVisitor;

        impl<'de> Visitor<'de> for MembersVisitor {
            type Value = Members;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = BTreeMap::new();
                while let Some((key, value)) = map.next_entry()? {
                    match members.entry(key) {
                        Entry::Vacant(entry) => {
                            entry.insert(Some(value));
                        }
                        Entry::Occupied(mut entry) => {
                            entry.insert(None);
                        }
                    }
                }
                Ok(Members(members))
            }
        }

        deserializer.deserialize_map(MembersVisitor)
    }
}

/// The fields of a body that the check reads. Every other key passes.
#[derive(Deserialize)]
struct Fields {
    model: String,
    max_tokens: u64,
    // `llama-server` reads the first two as other names of `max_tokens`, and the last two as the
    // number of answers. Each one changes how much output a call can give.
    #[serde(default, deserialize_with = "present")]
    max_completion_tokens: bool,
    #[serde(default, deserialize_with = "present")]
    n_predict: bool,
    #[serde(default, deserialize_with = "present")]
    n_cmpl: bool,
    #[serde(default, deserialize_with = "present")]
    n: bool,
}

/// True for a key that is there, whatever its value is.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer).map(|_| true)
}

/// Checks that a body asks for the model and the output limit of the settings, and for no other
/// limit. The only error is [`Reason::RequestFieldsInvalid`].
pub fn check_request_fields(body: &[u8], route: &LocalRoute) -> Result<(), Reason> {
    let fields: Fields = parse_object(body).ok_or(Reason::RequestFieldsInvalid)?;
    let another_limit =
        fields.max_completion_tokens || fields.n_predict || fields.n_cmpl || fields.n;
    if fields.model == route.model
        && fields.max_tokens == u64::from(route.max_output_tokens)
        && !another_limit
    {
        Ok(())
    } else {
        Err(Reason::RequestFieldsInvalid)
    }
}
