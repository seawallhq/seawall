//! What the gateway and the model service share.
//!
//! [`config`] reads the settings file, which turns models off or allows a model on the same machine
//! only. [`wire`] holds the messages between the gateway and the model service, and tells the service
//! the user of a caller. [`open_models`] is the built-in list of open-weight models.
//!
//! [`filter`] refuses an advisory that holds a secret or a value of the scope file. [`chat`] builds
//! the body of a call from a filtered advisory, checks a body against the settings and reads the
//! answer. [`templates`] holds the built-in instructions and the advisory of the model test,
//! [`schema`] the form of an answer, and [`pseudonym`] the stand-in names of the targets.
//!
//! [`statement`] says what the programs of Seawall can send, from the settings and from the unit of the
//! model service.
//!
//! The crate opens no network connection and starts no program. It reads one file, the settings file,
//! and writes none. An input never panics: every failure is a value. docs/designs/models_local_operation.md, "The model
//! service", gives the rules.

use serde::de::{DeserializeOwned, IntoDeserializer, MapAccess, Visitor, value};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::marker::PhantomData;

pub mod chat;
pub mod config;
pub mod filter;
pub mod open_models;
pub mod pseudonym;
pub mod schema;
pub mod statement;
pub mod templates;
pub mod wire;

/// A way to reach a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    /// A runtime on a loopback address of the same machine.
    Local,
    /// An endpoint on another machine. It is not built yet: a request can name it, so that the
    /// model service can refuse it with [`Reason::RouteOff`].
    Hosted,
}

/// Why the model service refuses a request, or why a call failed. The list is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The caller is not the user of the gateway.
    NotGateway,
    /// The header is over 4096 bytes.
    LineTooLong,
    /// The header is not a valid request, or the message was cut short.
    MalformedRequest,
    /// The header names an operation that does not exist.
    UnknownOperation,
    /// The settings file cannot be read or is invalid.
    ConfigInvalid,
    /// The settings turn models off.
    ModelOff,
    /// The settings do not have the route.
    RouteOff,
    /// The settings file is not the one that the caller read.
    ConfigChanged,
    /// The body is over its limit.
    BodyTooLarge,
    /// The body does not ask for the model and the output limit of the settings.
    RequestFieldsInvalid,
    /// Another call on the route runs, or the check of the model file has no result yet.
    Busy,
    /// The model file is not the one of the settings.
    ModelDigestMismatch,
    /// No connection to the route.
    Unreachable,
    /// No whole response in time.
    Timeout,
    /// The reply is not HTTP, or its status is outside 100 to 599.
    BadResponse,
}

/// Whether the text is a SHA-256 value: 64 lower-case hex digits.
pub fn valid_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The SHA-256 of the bytes, as 64 lower-case hex digits.
fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A value that only a JSON object gives. A derived struct also reads a JSON array, by position.
#[derive(Serialize)]
#[serde(transparent)]
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(value::MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

/// Reads JSON text that is one object, with nothing but white space around it.
///
/// The target is always a typed struct, never `serde_json::Value`: with the feature `raw_value`,
/// which this crate turns on for [`chat::parse`], a `Value` can show other content than the text
/// has. The bytes must be UTF-8, because `serde_json` does not check the text of a skipped value.
fn parse_object<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let text = std::str::from_utf8(bytes).ok()?;
    let Object(value) = serde_json::from_str(text).ok()?;
    Some(value)
}

/// Reads an enum from a JSON string. A derived enum also reads the object `{"<name>":null}`.
fn word<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    T::deserialize(String::deserialize(deserializer)?.into_deserializer())
}

/// As [`word`], and null is `None`. The key must be there.
fn word_or_null<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    Option::<String>::deserialize(deserializer)?
        .map(|text| T::deserialize(text.into_deserializer()))
        .transpose()
}
