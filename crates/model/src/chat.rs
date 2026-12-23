//! The body of a call: one chat completions request, as JSON.

use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};

use crate::config::LocalRoute;
use crate::{Reason, parse_object};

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
