// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Owner-only file creation, atomic publication, and secret-file reading.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::Path,
};

use tempfile::NamedTempFile;

use crate::error::{CliError, Result};

/// Owner-only file mode.
pub const FILE_MODE: u32 = 0o600;
/// Owner-only directory mode.
pub const DIRECTORY_MODE: u32 = 0o700;
/// Maximum accepted secret-file size.
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Create a directory tree with owner-only permissions, independent of umask.
///
/// # Errors
///
/// Returns an operational error when the directory cannot be created or
/// secured.
pub fn ensure_directory(path: &Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    if path.exists() {
        return Err(CliError::operational(format!(
            "cannot create directory {}: a non-directory already exists",
            path.display()
        )));
    }
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        ensure_directory(parent)?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(DIRECTORY_MODE);
    }
    builder
        .create(path)
        .map_err(|error| CliError::operational(format!("could not create directory {}: {error}", path.display())))?;
    set_directory_mode(path)
}

/// Set owner-only permissions on a directory.
///
/// # Errors
///
/// Returns an operational error when permissions cannot be applied.
pub fn set_directory_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(DIRECTORY_MODE)).map_err(|error| {
            CliError::operational(format!(
                "could not set owner-only permissions on directory {}: {error}",
                path.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}


/// Ensure a CLI-managed directory is owner-only.
///
/// Missing directories are created with mode `0700`. An existing
/// group/world-accessible directory is tightened to `0700` when the process
/// owns it; a symlink or a directory that cannot be secured is rejected.
///
/// # Errors
///
/// Returns an operational error when the directory cannot be created or is
/// not owner-only.
pub fn ensure_private_directory(path: &Path) -> Result<()> {
    ensure_directory(path)?;
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| CliError::operational(format!("could not inspect directory {}: {error}", path.display())))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(CliError::operational(format!(
            "{} must be a real directory, not a symlink",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(DIRECTORY_MODE)).map_err(|error| {
                CliError::operational(format!(
                    "directory {} is group/world accessible (mode {:04o}) and could not be secured: {error}",
                    path.display(),
                    mode & 0o777
                ))
            })?;
        }
    }
    Ok(())
}

/// Ensure the parent directory of `path` exists with owner-only permissions.
///
/// # Errors
///
/// Returns an operational error when the parent cannot be created.
pub fn ensure_parent_directory(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_directory(parent)
}

/// Atomically write `bytes` to `path` with mode `0600`, replacing an existing
/// non-directory entry.
///
/// The temporary file is created in the destination directory with
/// `create_new`/`O_EXCL` semantics, so a pre-existing symlink is never opened
/// or followed. Publication is an atomic rename.
///
/// # Errors
///
/// Returns an operational error when the file cannot be written or synced.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure_parent_directory(path)?;
    let parent = parent_directory(path);
    let mut temporary = secure_tempfile(parent)?;
    set_tempfile_mode(&temporary)?;
    temporary
        .write_all(bytes)
        .map_err(|error| CliError::operational(format!("could not write {}: {error}", path.display())))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| CliError::operational(format!("could not sync {}: {error}", path.display())))?;
    temporary
        .persist(path)
        .map_err(|error| CliError::operational(format!("could not publish {}: {error}", path.display())))?;
    sync_directory(parent)
}

/// Publish a new secret file without replacing any existing object.
///
/// The final path is preflighted and then published with no-clobber
/// semantics. An existing file, directory, or symlink causes an error and is
/// left untouched.
///
/// # Errors
///
/// Returns an operational error when the destination exists or cannot be
/// written safely.
#[expect(
    clippy::too_many_lines,
    reason = "no-clobber publication keeps preflight, write, and fsync together"
)]
pub fn write_new_secret(path: &Path, contents: &str) -> Result<()> {
    ensure_parent_directory(path)?;
    if fs::symlink_metadata(path).is_ok() {
        return Err(CliError::operational(format!(
            "refusing to overwrite existing credential file {}",
            path.display()
        )));
    }
    let parent = parent_directory(path);
    let mut temporary = secure_tempfile(parent)?;
    set_tempfile_mode(&temporary)?;
    temporary
        .write_all(contents.as_bytes())
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|error| CliError::operational(format!("could not write {}: {error}", path.display())))?;
    match temporary.persist_noclobber(path) {
        Ok(_) => {},
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(CliError::operational(format!(
                "refusing to overwrite existing credential file {}",
                path.display()
            )));
        },
        Err(error) => {
            return Err(CliError::operational(format!(
                "could not publish {}: {}",
                path.display(),
                error.error
            )));
        },
    }
    set_file_mode(path)?;
    sync_directory(parent)
}

/// Read a one-line secret from an owner-only regular file.
///
/// The file must not be a symlink or group/world-accessible. Exactly one
/// non-empty line is accepted; one trailing LF or CRLF is removed.
///
/// # Errors
///
/// Returns an operational error describing the permission or format problem
/// without including the file contents.
#[expect(
    clippy::too_many_lines,
    reason = "permission and format checks stay together as one trust boundary"
)]
pub fn read_secret(path: &Path) -> Result<String> {
    let link_metadata = fs::symlink_metadata(path).map_err(|error| {
        CliError::operational(format!("could not inspect credential file {}: {error}", path.display()))
    })?;
    if link_metadata.file_type().is_symlink() {
        return Err(CliError::operational(format!(
            "credential file {} must not be a symlink",
            path.display()
        )));
    }
    if !link_metadata.is_file() {
        return Err(CliError::operational(format!(
            "credential file {} is not a regular file",
            path.display()
        )));
    }
    check_owner_only(&link_metadata, path)?;
    if link_metadata.len() > MAX_SECRET_FILE_BYTES {
        return Err(CliError::operational(format!(
            "credential file {} is too large",
            path.display()
        )));
    }

    let mut file = File::open(path).map_err(|error| {
        CliError::operational(format!("could not open credential file {}: {error}", path.display()))
    })?;
    verify_same_file(&link_metadata, &file, path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| {
        CliError::operational(format!("could not read credential file {}: {error}", path.display()))
    })?;
    parse_secret_bytes(path, &bytes)
}

/// Parse the one-line secret representation.
fn parse_secret_bytes(path: &Path, bytes: &[u8]) -> Result<String> {
    if bytes.contains(&0) {
        return Err(CliError::operational(format!(
            "credential file {} contains a NUL byte",
            path.display()
        )));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_error| CliError::operational(format!("credential file {} is not valid UTF-8", path.display())))?;
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if line.is_empty() {
        return Err(CliError::operational(format!(
            "credential file {} is empty",
            path.display()
        )));
    }
    if line.contains(['\n', '\r']) {
        return Err(CliError::operational(format!(
            "credential file {} must contain exactly one non-empty line",
            path.display()
        )));
    }
    Ok(line.to_owned())
}

/// Verify that `file` is the same object observed by `symlink_metadata`.
#[cfg(unix)]
fn verify_same_file(expected: &fs::Metadata, file: &File, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let actual = file.metadata().map_err(|error| {
        CliError::operational(format!(
            "could not inspect open credential file {}: {error}",
            path.display()
        ))
    })?;
    if expected.dev() != actual.dev() || expected.ino() != actual.ino() {
        return Err(CliError::operational(format!(
            "credential file {} changed while it was being opened",
            path.display()
        )));
    }
    Ok(())
}

/// Non-Unix fallback.
#[cfg(not(unix))]
fn verify_same_file(_expected: &fs::Metadata, _file: &File, _path: &Path) -> Result<()> {
    Ok(())
}

/// Reject group/world-accessible credential files on Unix.
#[cfg(unix)]
fn check_owner_only(metadata: &fs::Metadata, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = metadata.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(CliError::operational(format!(
            "credential file {} is group/world accessible (mode {:04o}); run: chmod 0600 {}",
            path.display(),
            mode & 0o777,
            path.display()
        )));
    }
    Ok(())
}

/// Non-Unix fallback.
#[cfg(not(unix))]
fn check_owner_only(_metadata: &fs::Metadata, _path: &Path) -> Result<()> {
    Ok(())
}

/// Build a temporary file in `directory` with owner-only permissions.
fn secure_tempfile(directory: &Path) -> Result<NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(".praxis-tmp-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(fs::Permissions::from_mode(FILE_MODE));
    }
    builder
        .tempfile_in(directory)
        .map_err(|error| CliError::operational(format!("could not create temporary file: {error}")))
}

/// Apply the exact owner-only mode to an open temporary file.
fn set_tempfile_mode(file: &NamedTempFile) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(FILE_MODE))
            .map_err(|error| CliError::operational(format!("could not secure temporary file: {error}")))?;
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }
    Ok(())
}

/// Set owner-only permissions on a file.
fn set_file_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(FILE_MODE)).map_err(|error| {
            CliError::operational(format!(
                "could not set owner-only permissions on {}: {error}",
                path.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Resolve the parent directory of a path.
fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Fsync a directory so a rename/link is durable.
///
/// # Errors
///
/// Returns an operational error when the directory cannot be opened or
/// synced.
pub fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| CliError::operational(format!("could not sync directory {}: {error}", path.display())))
}

/// Ensure `file` is owner-only on Unix.
///
/// # Errors
///
/// Returns an operational error when the file cannot be inspected or is
/// group/world-accessible.
pub fn require_owner_only_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| CliError::operational(format!("could not inspect {}: {error}", path.display())))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CliError::operational(format!(
            "{} must be a regular, non-symlink file",
            path.display()
        )));
    }
    check_owner_only(&metadata, path)
}

/// Remove a file and fsync its parent directory.
///
/// # Errors
///
/// Returns an operational error when the file cannot be removed or the parent
/// cannot be synced. A missing file is treated as success.
pub fn remove_file_durable(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {},
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(CliError::operational(format!(
                "could not remove {}: {error}",
                path.display()
            )));
        },
    }
    sync_directory(parent_directory(path))
}

/// Create a file with `create_new` semantics and an owner-only mode.
///
/// # Errors
///
/// Returns an operational error when the file already exists or cannot be
/// created.
pub fn create_new_file(path: &Path) -> Result<File> {
    ensure_parent_directory(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(FILE_MODE);
    }
    let file = options
        .open(path)
        .map_err(|error| CliError::operational(format!("could not create {}: {error}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(FILE_MODE))
            .map_err(|error| CliError::operational(format!("could not secure {}: {error}", path.display())))?;
    }
    Ok(file)
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn secure_writes_use_owner_only_modes_and_atomic_replacement() {
        let temp = tempfile::tempdir().expect("tempdir");
        let directory = temp.path().join("nested");
        let path = directory.join("config.yaml");
        write_atomic(&path, b"first\n").expect("first write");
        assert_eq!(fs::metadata(&directory).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        write_atomic(&path, b"second\n").expect("replacement");
        assert_eq!(fs::read_to_string(&path).unwrap(), "second\n");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn secret_files_are_one_line_and_owner_only() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("credentials/admin.key");
        write_new_secret(&path, "padmin-id_secret\n").expect("write secret");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(read_secret(&path).unwrap(), "padmin-id_secret");
    }

    #[test]
    fn secret_files_reject_existing_targets_and_symlinks() {
        let temp = tempfile::tempdir().expect("tempdir");
        let target = temp.path().join("target");
        fs::write(&target, "keep-me").expect("target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod");
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let error = write_new_secret(&link, "new-secret\n").expect_err("symlink must be refused");
        assert!(error.to_string().contains("refusing to overwrite"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep-me");
        let error = write_new_secret(&target, "new-secret\n").expect_err("existing file must be refused");
        assert!(error.to_string().contains("refusing to overwrite"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep-me");
    }

    #[test]
    fn group_or_world_accessible_credentials_are_refused() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("key");
        fs::write(&path, "secret\n").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("chmod");
        let error = read_secret(&path).expect_err("unsafe mode");
        let message = error.to_string();
        assert!(message.contains("chmod 0600"), "{message}");
        assert!(!message.contains("secret\n"), "{message}");
    }

    #[test]
    fn secret_reader_rejects_multiline_empty_and_nul_content() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("key");
        for (contents, expected) in [("one\ntwo\n", "exactly one"), ("\n", "empty"), ("abc\u{0}\n", "NUL")] {
            fs::write(&path, contents).expect("write");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
            let error = read_secret(&path).expect_err("invalid secret");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn atomic_write_does_not_follow_a_destination_symlink() {
        let temp = tempfile::tempdir().expect("tempdir");
        let target = temp.path().join("target");
        fs::write(&target, "original").expect("target");
        let link = temp.path().join("config.yaml");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        write_atomic(&link, b"replacement").expect("atomic replace");
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");
        assert_eq!(fs::read_to_string(&link).unwrap(), "replacement");
        assert!(!fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    }

    #[test]
    fn create_new_refuses_an_existing_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("lock");
        create_new_file(&path).expect("create");
        assert!(create_new_file(&path).is_err());
    }

    #[test]
    fn owner_only_check_rejects_symlinks() {
        let temp = tempfile::tempdir().expect("tempdir");
        let target = temp.path().join("target");
        fs::write(&target, "secret").expect("target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod");
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(require_owner_only_file(&link).is_err());
        assert!(require_owner_only_file(&target).is_ok());
    }
}
