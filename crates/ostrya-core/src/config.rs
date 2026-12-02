//! The typed config API: the traits of the groups and the keys, the text
//! form of a value, and the error of a value with its group and its key.
//!
//! - [`Group`], [`Key`], [`SingleKey`], [`Overridable`], and [`Settable`]
//!   are the traits of the keys and the groups. [`UserGroup`] is the trait
//!   of a group of a library user.
//! - [`Value`] is the text form of a value, and [`ValueError`] is its parse
//!   error.
//! - [`decode_string`], [`encode_string`], [`decode_bool`], [`encode_bool`],
//!   [`decode_integer`], [`encode_integer`], [`decode_string_list`], and
//!   [`encode_string_list`] read and write the text of the key file.
//! - [`Lookup`] gives a value and its source.
//! - [`ConfigError`] is the error of a [`ValueError`] with its group and its
//!   key. The `ostrya` crate converts each variant to the variant of
//!   `ostrya::Error` with the same name, with the same text.
//!
//! The `ostrya` crate re-exports each item under `ostrya::config`.

mod error;
mod lookup;
mod typed;
mod value;

pub use error::ConfigError;
pub use lookup::Lookup;
pub use typed::{Group, Key, Overridable, Settable, SingleKey, UserGroup};
#[doc(hidden)]
pub use typed::{OutputOf, ValueOf, lists, sealed, str_eq};
#[doc(hidden)]
pub use value::value_error;
pub use value::{
    Value, ValueError, decode_bool, decode_integer, decode_string, decode_string_list, encode_bool,
    encode_integer, encode_string, encode_string_list,
};
