//! Plain-data keys and values for typed map access.
//!
//! cilium/ebpf marshals Go structs field by field with `encoding/binary`
//! (native endianness, no implicit padding), which is why every C hole has
//! an explicit pad field in the Go mirrors (docs/riir/dataplane.md 2.1). A
//! Rust mirror is a `#[repr(C)]` struct with the same explicit pad fields;
//! declare it with [`pod!`](crate::pod!), which checks at compile time that
//! the struct has no implicit padding, so its bytes are fully defined and
//! a zeroed pad field hashes the same as Go's.

/// Plain data: any byte pattern is a valid value and the type has no
/// padding bytes.
///
/// # Safety
///
/// Implement only for `#[repr(C)]` (or primitive) types without padding
/// whose fields are all `Pod`. Use [`pod!`](crate::pod!) for structs.
pub unsafe trait Pod: Copy + 'static {}

macro_rules! impl_pod {
    ($($t:ty),*) => { $(
        // SAFETY: primitive integers have no padding and no invalid values.
        unsafe impl Pod for $t {}
    )* };
}

impl_pod!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128, usize, isize);

// SAFETY: arrays of Pod have no padding between elements.
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

/// The bytes of a value.
pub fn bytes_of<T: Pod>(value: &T) -> &[u8] {
    // SAFETY: T is Pod, so every byte is initialised.
    unsafe { std::slice::from_raw_parts(value as *const T as *const u8, std::mem::size_of::<T>()) }
}

/// The bytes of a value, writable.
pub fn bytes_of_mut<T: Pod>(value: &mut T) -> &mut [u8] {
    // SAFETY: T is Pod, so any byte pattern written is a valid T.
    unsafe { std::slice::from_raw_parts_mut(value as *mut T as *mut u8, std::mem::size_of::<T>()) }
}

/// The bytes of a slice of values.
pub fn slice_bytes<T: Pod>(values: &[T]) -> &[u8] {
    // SAFETY: as bytes_of, for each element.
    unsafe { std::slice::from_raw_parts(values.as_ptr() as *const u8, std::mem::size_of_val(values)) }
}

/// The bytes of a slice of values, writable.
pub fn slice_bytes_mut<T: Pod>(values: &mut [T]) -> &mut [u8] {
    // SAFETY: as bytes_of_mut, for each element.
    unsafe { std::slice::from_raw_parts_mut(values.as_mut_ptr() as *mut u8, std::mem::size_of_val(values)) }
}

/// A value read from bytes; None when the length differs.
pub fn from_bytes<T: Pod>(bytes: &[u8]) -> Option<T> {
    if bytes.len() != std::mem::size_of::<T>() {
        return None;
    }
    // SAFETY: the length matches and T is Pod; read_unaligned copes with
    // any alignment of the buffer.
    Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const T) })
}

/// An all-zero value.
pub fn zeroed<T: Pod>() -> T {
    // SAFETY: all-zero bytes are a valid Pod value.
    unsafe { std::mem::zeroed() }
}

/// Declares a `#[repr(C)]` plain-data struct for map keys and values and
/// checks at compile time that it has no implicit padding (its size is the
/// sum of its fields' sizes) and that every field is [`Pod`].
///
/// ```
/// veer_ebpf::pod! {
///     /// struct rule_key_v4 (12 bytes).
///     #[derive(Debug, PartialEq, Eq, Hash)]
///     pub struct RuleKeyV4 {
///         pub ifindex: u32,
///         pub dst_addr: u32,
///         pub dst_port: u16,
///         pub proto: u8,
///         pub pad: u8,
///     }
/// }
/// assert_eq!(std::mem::size_of::<RuleKeyV4>(), 12);
/// ```
#[macro_export]
macro_rules! pod {
    ($(#[$meta:meta])* $vis:vis struct $name:ident {
        $($(#[$fmeta:meta])* $fvis:vis $field:ident : $ty:ty),* $(,)?
    }) => {
        $(#[$meta])*
        #[repr(C)]
        #[derive(Clone, Copy)]
        $vis struct $name {
            $($(#[$fmeta])* $fvis $field: $ty),*
        }

        // SAFETY: repr(C), every field is Pod and the size check below
        // rules out padding.
        unsafe impl $crate::pod::Pod for $name {}

        const _: () = {
            #[allow(dead_code)]
            fn fields_are_pod() {
                fn is_pod<T: $crate::pod::Pod>() {}
                $(is_pod::<$ty>();)*
            }
            assert!(
                ::core::mem::size_of::<$name>() == 0 $(+ ::core::mem::size_of::<$ty>())*,
                concat!(stringify!($name), " has implicit padding; add explicit pad fields")
            );
        };

        impl ::core::default::Default for $name {
            fn default() -> Self {
                $crate::pod::zeroed()
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::pod! {
        #[derive(Debug, PartialEq)]
        struct Key {
            a: u32,
            b: u16,
            c: u8,
            pad: u8,
        }
    }

    #[test]
    fn round_trips() {
        let key = Key { a: 0x01020304, b: 0x0506, c: 7, pad: 0 };
        let bytes = bytes_of(&key).to_vec();
        assert_eq!(bytes, vec![4, 3, 2, 1, 6, 5, 7, 0]);
        assert_eq!(from_bytes::<Key>(&bytes), Some(key));
        assert_eq!(from_bytes::<Key>(&bytes[1..]), None);
        assert_eq!(Key::default(), Key { a: 0, b: 0, c: 0, pad: 0 });
        let mut many = [Key::default(); 2];
        slice_bytes_mut(&mut many)[8] = 9;
        assert_eq!(many[1].a, 9);
    }
}
