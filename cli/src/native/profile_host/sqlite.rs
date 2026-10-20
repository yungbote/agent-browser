//! Read-only queries through the host's own libsqlite3, loaded at run time
//! (the workspace image carries it; the driver links no SQLite of its own).
//! The reader opens read-only, including committed WAL state. No profile row
//! or schema is written by this owner.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::Path;

pub(crate) enum Column {
    Text(String),
    Integer(i64),
    Blob(Vec<u8>),
    Null,
}

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_INTEGER: c_int = 1;
const SQLITE_BLOB: c_int = 4;
const SQLITE_NULL: c_int = 5;
const SQLITE_OPEN_READONLY: c_int = 0x1;
const SQLITE_OPEN_URI: c_int = 0x40;

type Open = unsafe extern "C" fn(*const c_char, *mut *mut c_void, c_int, *const c_char) -> c_int;
type Prepare = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    c_int,
    *mut *mut c_void,
    *mut *const c_char,
) -> c_int;
type Step = unsafe extern "C" fn(*mut c_void) -> c_int;
type ColumnCount = unsafe extern "C" fn(*mut c_void) -> c_int;
type ColumnType = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type ColumnText = unsafe extern "C" fn(*mut c_void, c_int) -> *const u8;
type ColumnInt = unsafe extern "C" fn(*mut c_void, c_int) -> i64;
type ColumnBlob = unsafe extern "C" fn(*mut c_void, c_int) -> *const c_void;
type ColumnBytes = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type Finish = unsafe extern "C" fn(*mut c_void) -> c_int;

struct Library {
    open: Open,
    prepare: Prepare,
    step: Step,
    column_count: ColumnCount,
    column_type: ColumnType,
    column_text: ColumnText,
    column_int: ColumnInt,
    column_blob: ColumnBlob,
    column_bytes: ColumnBytes,
    finalize: Finish,
    close: Finish,
}

fn library() -> Result<&'static Library, &'static str> {
    static LIBRARY: std::sync::OnceLock<Option<Library>> = std::sync::OnceLock::new();
    LIBRARY
        .get_or_init(load)
        .as_ref()
        .ok_or("this host has no libsqlite3")
}

#[cfg(unix)]
fn load() -> Option<Library> {
    // SAFETY: dlopen and dlsym take NUL-terminated names; each symbol is cast
    // to the signature SQLite's C API documents for it. The handle is never
    // closed, so the functions stay valid for the process.
    unsafe {
        let handle = ["libsqlite3.so.0", "libsqlite3.so", "libsqlite3.dylib"]
            .iter()
            .map(|name| CString::new(*name).unwrap())
            .map(|name| libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL))
            .find(|handle| !handle.is_null())?;
        let symbol = |name: &CStr| {
            let found = libc::dlsym(handle, name.as_ptr());
            (!found.is_null()).then_some(found)
        };
        Some(Library {
            open: std::mem::transmute::<*mut c_void, Open>(symbol(c"sqlite3_open_v2")?),
            prepare: std::mem::transmute::<*mut c_void, Prepare>(symbol(c"sqlite3_prepare_v2")?),
            step: std::mem::transmute::<*mut c_void, Step>(symbol(c"sqlite3_step")?),
            column_count: std::mem::transmute::<*mut c_void, ColumnCount>(symbol(
                c"sqlite3_column_count",
            )?),
            column_type: std::mem::transmute::<*mut c_void, ColumnType>(symbol(
                c"sqlite3_column_type",
            )?),
            column_text: std::mem::transmute::<*mut c_void, ColumnText>(symbol(
                c"sqlite3_column_text",
            )?),
            column_int: std::mem::transmute::<*mut c_void, ColumnInt>(symbol(
                c"sqlite3_column_int64",
            )?),
            column_blob: std::mem::transmute::<*mut c_void, ColumnBlob>(symbol(
                c"sqlite3_column_blob",
            )?),
            column_bytes: std::mem::transmute::<*mut c_void, ColumnBytes>(symbol(
                c"sqlite3_column_bytes",
            )?),
            finalize: std::mem::transmute::<*mut c_void, Finish>(symbol(c"sqlite3_finalize")?),
            close: std::mem::transmute::<*mut c_void, Finish>(symbol(c"sqlite3_close_v2")?),
        })
    }
}

#[cfg(not(unix))]
fn load() -> Option<Library> {
    None
}

/// Every row `query` answers from the database file at `path`, opened
/// read-only, including a committed WAL left by a previously stopped browser.
pub(crate) fn rows(path: &Path, query: &str) -> Result<Vec<Vec<Column>>, &'static str> {
    const FAILED: &str = "the profile's database could not be read";
    let library = library()?;
    let uri = CString::new(format!("file:{}?mode=ro", uri_path(path))).map_err(|_| FAILED)?;
    let query = CString::new(query).map_err(|_| FAILED)?;
    let mut database = std::ptr::null_mut();
    // SAFETY: every pointer passed is valid for the call; the database and
    // statement handles are released on every path below.
    unsafe {
        let opened = (library.open)(
            uri.as_ptr(),
            &mut database,
            SQLITE_OPEN_READONLY | SQLITE_OPEN_URI,
            std::ptr::null(),
        );
        let result = if opened != SQLITE_OK {
            Err(FAILED)
        } else {
            let mut statement = std::ptr::null_mut();
            if (library.prepare)(
                database,
                query.as_ptr(),
                -1,
                &mut statement,
                std::ptr::null_mut(),
            ) != SQLITE_OK
            {
                Err(FAILED)
            } else {
                let rows = read_rows(library, statement);
                (library.finalize)(statement);
                rows.ok_or(FAILED)
            }
        };
        (library.close)(database);
        result
    }
}

/// # Safety
/// `statement` is a prepared statement of `library`.
unsafe fn read_rows(library: &Library, statement: *mut c_void) -> Option<Vec<Vec<Column>>> {
    let mut rows = Vec::new();
    loop {
        match (library.step)(statement) {
            SQLITE_ROW => {}
            SQLITE_DONE => return Some(rows),
            _ => return None,
        }
        let columns = (library.column_count)(statement);
        rows.push(
            (0..columns)
                .map(|index| match (library.column_type)(statement, index) {
                    SQLITE_NULL => Column::Null,
                    SQLITE_INTEGER => Column::Integer((library.column_int)(statement, index)),
                    SQLITE_BLOB => {
                        let size = (library.column_bytes)(statement, index);
                        let bytes = (library.column_blob)(statement, index);
                        if size == 0 {
                            Column::Blob(Vec::new())
                        } else if size < 0 || bytes.is_null() {
                            Column::Null
                        } else {
                            Column::Blob(
                                std::slice::from_raw_parts(bytes.cast::<u8>(), size as usize)
                                    .to_vec(),
                            )
                        }
                    }
                    _ => {
                        let text = (library.column_text)(statement, index);
                        if text.is_null() {
                            Column::Null
                        } else {
                            Column::Text(CStr::from_ptr(text.cast()).to_string_lossy().into_owned())
                        }
                    }
                })
                .collect(),
        );
    }
}

/// A file path as a URI path: every byte outside the unreserved set and `/`
/// is percent-encoded.
fn uri_path(path: &Path) -> String {
    path.to_string_lossy()
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}
