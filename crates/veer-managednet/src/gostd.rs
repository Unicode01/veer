//! The bits of Go's standard library this crate uses, from veer-gocompat
//! (`path/filepath`, `*os.PathError` text) and veer-sys (`net.ParseMAC`),
//! under the names its modules know them by.

pub(crate) use veer_gocompat::filepath;
#[cfg(target_os = "linux")]
pub(crate) use veer_gocompat::os::io_text as io_error_text;
pub(crate) use veer_gocompat::os::path_error;
pub(crate) use veer_sys::goip::parse_mac;
