//! encoding/json error values with Go's `Error()` texts.

use std::fmt;

/// An encoding/json error. `Display` is Go's `err.Error()`.
#[derive(Debug)]
pub enum Error {
    /// `*json.SyntaxError`.
    Syntax { msg: String, offset: i64 },
    /// `*json.UnmarshalTypeError`.
    UnmarshalType {
        /// "string", "number", "number 1.5", "bool", "array", "object", "null".
        value: String,
        /// `reflect.Type.String()` of the target, e.g. "int", "[]string", "app.Config".
        type_name: String,
        offset: i64,
        /// `reflect.Type.Name()` of the innermost struct, "" when none.
        struct_name: String,
        /// Dotted field path from the root value.
        field: String,
    },
    /// `*json.UnsupportedTypeError`: "json: unsupported type: T".
    UnsupportedType(String),
    /// `*json.UnsupportedValueError`: "json: unsupported value: S".
    UnsupportedValue(String),
    /// `*json.MarshalerError`.
    Marshaler { type_name: String, source_func: &'static str, err: Box<Error> },
    /// `io.EOF`.
    Eof,
    /// `io.ErrUnexpectedEOF`.
    UnexpectedEof,
    /// A read error from the underlying reader.
    Io(std::io::Error),
    /// Any other error, already rendered (fmt.Errorf texts, custom
    /// UnmarshalJSON/UnmarshalText errors, base64 errors).
    Message(String),
}

impl Error {
    pub fn msg(text: impl Into<String>) -> Error {
        Error::Message(text.into())
    }

    pub(crate) fn syntax(msg: impl Into<String>, offset: i64) -> Error {
        Error::Syntax { msg: msg.into(), offset }
    }

    /// `err == io.EOF`.
    pub fn is_eof(&self) -> bool {
        matches!(self, Error::Eof)
    }

    /// Whether this is a `*json.SyntaxError`.
    pub fn is_syntax(&self) -> bool {
        matches!(self, Error::Syntax { .. })
    }

    /// Whether this is a `*json.UnmarshalTypeError`.
    pub fn is_unmarshal_type(&self) -> bool {
        matches!(self, Error::UnmarshalType { .. })
    }

    /// `SyntaxError.Offset` / `UnmarshalTypeError.Offset`.
    pub fn offset(&self) -> Option<i64> {
        match self {
            Error::Syntax { offset, .. } | Error::UnmarshalType { offset, .. } => Some(*offset),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Syntax { msg, .. } => f.write_str(msg),
            Error::UnmarshalType { value, type_name, struct_name, field, .. } => {
                if !struct_name.is_empty() || !field.is_empty() {
                    write!(
                        f,
                        "json: cannot unmarshal {value} into Go struct field {struct_name}.{field} of type {type_name}"
                    )
                } else {
                    write!(f, "json: cannot unmarshal {value} into Go value of type {type_name}")
                }
            }
            Error::UnsupportedType(t) => write!(f, "json: unsupported type: {t}"),
            Error::UnsupportedValue(s) => write!(f, "json: unsupported value: {s}"),
            Error::Marshaler { type_name, source_func, err } => {
                write!(f, "json: error calling {source_func} for type {type_name}: {err}")
            }
            Error::Eof => f.write_str("EOF"),
            Error::UnexpectedEof => f.write_str("unexpected EOF"),
            Error::Io(err) => write!(f, "{err}"),
            Error::Message(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Marshaler { err, .. } => Some(err.as_ref()),
            Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Io(err)
    }
}

/// `Result` with a json [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
