//! The webview keeps the page's storage, with the key that signs as this
//! sender, in the app's data folder. Tauri would make that folder readable by
//! everyone on the computer: the shell makes it first, for its owner alone.

use std::fs::{DirBuilder, Permissions, set_permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;

const OWNER_ONLY: u32 = 0o700;

/// Makes `folder` for its owner alone, closing one that is already there.
pub fn make_private(folder: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(OWNER_ONLY).create(folder)?;
    set_permissions(folder, Permissions::from_mode(OWNER_ONLY))
}
