//! Where an opened file is saved. The webview library picks a name that is
//! free, but it takes a link to a missing file for a free name, and with no
//! downloads folder set it saves wherever the app was started from. The name
//! comes from whoever sealed the file, so the shell checks the place again.

use std::path::{Path, PathBuf};

/// The folder to save in: the user's downloads folder, or `Downloads` in the
/// home folder where none is set. `None` when there is neither.
pub fn folder(downloads: Option<PathBuf>, home: Option<PathBuf>) -> Option<PathBuf> {
    downloads.or_else(|| home.map(|home| home.join("Downloads")))
}

/// `wanted`, or the first `name (1).ext`, `name (2).ext`... that nothing has
/// yet, not even a link to a file that does not exist.
pub fn free_path(wanted: &Path) -> PathBuf {
    let taken = |path: &Path| path.symlink_metadata().is_ok();
    if !taken(wanted) {
        return wanted.to_path_buf();
    }
    let part = |part: Option<&std::ffi::OsStr>| part.unwrap_or_default().to_string_lossy().into_owned();
    let stem = part(wanted.file_stem());
    let extension = wanted.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    (1u32..)
        .map(|n| wanted.with_file_name(format!("{stem} ({n}){extension}")))
        .find(|path| !taken(path))
        .expect("some number is free")
}
