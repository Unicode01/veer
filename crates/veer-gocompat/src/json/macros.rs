//! [`go_json_struct!`](crate::go_json_struct): declares a struct with Go
//! `encoding/json` field rules, for Go structs that are not in
//! `veer-model` (anonymous request/response structs inside Go functions,
//! small local types).
//!
//! ```
//! use veer_gocompat::go_json_struct;
//! use veer_gocompat::json::GoSlice;
//!
//! go_json_struct! {
//!     /// Go: `var payload struct { ID int64 `json:"id"`; Tags []string `json:"tags,omitempty"` }`
//!     #[derive(Debug, Clone, Default, PartialEq)]
//!     pub struct Payload ["struct { ID int64 \"json:\\\"id\\\"\"; ... }"] {
//!         pub id: i64 => "id",
//!         pub tags: GoSlice<String> => "tags" [omitempty],
//!         pub count: i64 => "count" [string] as "int",
//!     }
//! }
//!
//! let p = Payload { id: 7, tags: GoSlice::nil(), count: 3 };
//! assert_eq!(veer_gocompat::json::marshal_string(&p).unwrap(), r#"{"id":7,"count":"3"}"#);
//! ```
//!
//! Each field is `vis name: Type => "json name" [options] as "go type"`;
//! An optional `extra { vis name: Type, ... }` block after the fields adds
//! struct fields that encoding/json ignores (unexported or tagged "-"); they
//! are not encoded or decoded, and `is_zero_value` looks only at the JSON
//! fields.
//!
//! options are any of `omitempty`, `omitzero`, `string`; `as "go type"`
//! (the Go type text used in decode error messages, e.g. `"int"` for a Go
//! `int` held in an `i64`) is optional. The bracketed string after the
//! struct name is the Go `reflect.Type.String()` of the struct
//! (`"app.Foo"`; for an anonymous struct, anything starting with
//! `"struct"`). Embedded structs are not supported here; veer-model's
//! generated code handles them.

/// See the [module docs](crate::json::macros).
#[macro_export]
macro_rules! go_json_struct {
    (
        $(#[$smeta:meta])*
        $svis:vis struct $name:ident [$go_name:literal] {
            $(
                $(#[$fmeta:meta])*
                $fvis:vis $field:ident : $fty:ty => $json:literal $([$($opt:ident),* $(,)?])? $(as $gotype:literal)?
            ),* $(,)?
        }
        $(
            // Fields of the Go struct that encoding/json ignores (unexported
            // or tagged "-"): plain fields, never encoded or decoded.
            // RIIR: added by the coordinator for generated types.
            extra {
                $(
                    $(#[$xmeta:meta])*
                    $xvis:vis $xfield:ident : $xty:ty
                ),* $(,)?
            }
        )?
    ) => {
        $(#[$smeta])*
        $svis struct $name {
            $(
                $(#[$fmeta])*
                $fvis $field: $fty,
            )*
            $($(
                $(#[$xmeta])*
                $xvis $xfield: $xty,
            )*)?
        }

        #[allow(dead_code)]
        impl $name {
            /// The JSON names of the fields.
            pub const JSON_FIELDS: &'static [&'static str] = &[ $( $json, )* ];
        }

        impl $crate::json::Marshal for $name {
            fn marshal_json(&self, e: &mut $crate::json::EncodeState) -> $crate::json::Result<()> {
                let mut s = e.begin_struct();
                $(
                    if !$crate::__go_json_omit!(&self.$field $(, $($opt),*)?) {
                        if $crate::__go_json_quoted!($($($opt)*)?) {
                            s.field_quoted(e, $json, &self.$field)?;
                        } else {
                            s.field(e, $json, &self.$field)?;
                        }
                    }
                )*
                s.end(e)
            }
            fn is_zero_value(&self) -> bool {
                true $( && $crate::json::Marshal::is_zero_value(&self.$field) )*
            }
        }

        impl $crate::json::Unmarshal for $name {
            fn unmarshal_json(&mut self, d: &mut $crate::json::DecodeState<'_>) -> $crate::json::Result<()> {
                static FIELDS: $crate::json::StructFields = $crate::json::StructFields::new(
                    $go_name,
                    $crate::json::go_struct_name($go_name),
                    &[ $( $crate::json::FieldDesc::new($json), )* ],
                );
                d.decode_struct(&FIELDS, |d, i| {
                    let mut idx = 0usize;
                    $(
                        if i == idx {
                            let go_type: ::core::option::Option<&'static str> = $crate::__go_json_type!($($gotype)?);
                            return if $crate::__go_json_quoted!($($($opt)*)?) {
                                d.field_quoted(&mut self.$field, go_type)
                            } else {
                                d.field(&mut self.$field, go_type)
                            };
                        }
                        idx += 1;
                    )*
                    let _ = idx;
                    Ok(())
                })
            }
            fn go_type_name() -> ::std::borrow::Cow<'static, str> {
                ::std::borrow::Cow::Borrowed($go_name)
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __go_json_omit {
    ($v:expr) => { false };
    ($v:expr, omitempty $(, $rest:ident)*) => {
        $crate::json::Marshal::is_empty_value($v) || $crate::__go_json_omit!($v $(, $rest)*)
    };
    ($v:expr, omitzero $(, $rest:ident)*) => {
        $crate::json::Marshal::is_zero_value($v) || $crate::__go_json_omit!($v $(, $rest)*)
    };
    ($v:expr, string $(, $rest:ident)*) => {
        $crate::__go_json_omit!($v $(, $rest)*)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __go_json_quoted {
    () => { false };
    (string $($rest:ident)*) => { true };
    ($other:ident $($rest:ident)*) => { $crate::__go_json_quoted!($($rest)*) };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __go_json_type {
    () => { ::core::option::Option::None };
    ($t:literal) => { ::core::option::Option::Some($t) };
}
