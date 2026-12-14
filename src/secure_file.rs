use anyhow::{Result, ensure};
use std::path::Path;
use zeroize::Zeroizing;

#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

pub(crate) fn read_stable_public_file(path: &Path, maximum_bytes: usize) -> Result<Vec<u8>> {
    ensure!(maximum_bytes > 0, "Public file size limit is invalid");
    read_stable_file_for_platform(path, maximum_bytes, false)
}

pub(crate) fn read_stable_private_string(
    path: &Path,
    maximum_bytes: usize,
) -> Result<Zeroizing<String>> {
    ensure!(maximum_bytes > 0, "Private file size limit is invalid");
    let mut contents = Zeroizing::new(read_stable_file_for_platform(path, maximum_bytes, true)?);
    ensure!(
        std::str::from_utf8(&contents).is_ok(),
        "Private file must contain UTF-8"
    );
    Ok(Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *contents))
            .expect("Private file UTF-8 was validated"),
    ))
}

#[cfg(unix)]
fn read_stable_file_for_platform(
    path: &Path,
    maximum_bytes: usize,
    private: bool,
) -> Result<Vec<u8>> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Secure file parent directory is required"))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("Secure file name is required"))?;
    let canonical_parent = std::fs::canonicalize(parent)?;
    let parent_metadata = std::fs::symlink_metadata(&canonical_parent)?;
    ensure!(
        parent_metadata.is_dir() && parent_metadata.mode() & 0o022 == 0,
        "Secure file parent directory must not allow group or other writes"
    );
    let parent_snapshot = UnixFileSnapshot::from_metadata(&parent_metadata);
    let resolved_path = canonical_parent.join(file_name);
    let path_metadata = std::fs::symlink_metadata(&resolved_path)?;
    validate_file_metadata(&path_metadata, maximum_bytes, private)?;
    let expected_snapshot = UnixFileSnapshot::from_metadata(&path_metadata);

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&resolved_path)?;
    let opened_metadata = file.metadata()?;
    validate_file_metadata(&opened_metadata, maximum_bytes, private)?;
    ensure!(
        UnixFileSnapshot::from_metadata(&opened_metadata) == expected_snapshot,
        "Secure file changed while it was opened"
    );

    let capacity = usize::try_from(opened_metadata.len())
        .unwrap_or(maximum_bytes)
        .min(maximum_bytes);
    let mut contents = Vec::with_capacity(capacity);
    file.by_ref()
        .take(u64::try_from(maximum_bytes)?.saturating_add(1))
        .read_to_end(&mut contents)?;
    ensure!(
        !contents.is_empty() && contents.len() <= maximum_bytes,
        "Secure file is empty or exceeds its size limit"
    );

    let opened_after_read = file.metadata()?;
    ensure!(
        UnixFileSnapshot::from_metadata(&opened_after_read) == expected_snapshot,
        "Secure file changed while it was read"
    );
    let path_after_read = std::fs::symlink_metadata(&resolved_path)?;
    ensure!(
        UnixFileSnapshot::from_metadata(&path_after_read) == expected_snapshot,
        "Secure file path changed while it was read"
    );
    let parent_after_read = std::fs::symlink_metadata(&canonical_parent)?;
    ensure!(
        UnixFileSnapshot::from_metadata(&parent_after_read) == parent_snapshot,
        "Secure file parent directory changed while it was read"
    );
    Ok(contents)
}

#[cfg(not(unix))]
fn read_stable_file_for_platform(
    _path: &Path,
    _maximum_bytes: usize,
    _private: bool,
) -> Result<Vec<u8>> {
    anyhow::bail!("Stable file loading requires a Unix host")
}

#[cfg(unix)]
fn validate_file_metadata(
    metadata: &std::fs::Metadata,
    maximum_bytes: usize,
    private: bool,
) -> Result<()> {
    ensure!(
        metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.nlink() == 1
            && if private {
                metadata.mode() & 0o177 == 0 && metadata.mode() & 0o400 != 0
            } else {
                metadata.mode() & 0o022 == 0
            }
            && metadata.len() <= u64::try_from(maximum_bytes)?,
        "File must be a single-link regular file with protected permissions and a bounded size"
    );
    Ok(())
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UnixFileSnapshot {
    device: u64,
    inode: u64,
    links: u64,
    mode: u32,
    owner: u32,
    group: u32,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[cfg(unix)]
impl UnixFileSnapshot {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            links: metadata.nlink(),
            mode: metadata.mode(),
            owner: metadata.uid(),
            group: metadata.gid(),
            size: metadata.len(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn rejects_unsafe_paths_and_unstable_file_shapes() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory =
            std::env::temp_dir().join(format!("praxis-relay-secure-file-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("identity-jwks.json");
        std::fs::write(&path, b"public-jwks").unwrap();
        assert_eq!(read_stable_public_file(&path, 64).unwrap(), b"public-jwks");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_stable_public_file(&path, 64).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_stable_public_file(&path, 4).is_err());

        let hard_link = directory.join("identity-jwks-hard-link.json");
        std::fs::hard_link(&path, &hard_link).unwrap();
        assert!(read_stable_public_file(&path, 64).is_err());
        std::fs::remove_file(hard_link).unwrap();

        let symbolic_link = directory.join("identity-jwks-link.json");
        symlink(&path, &symbolic_link).unwrap();
        assert!(read_stable_public_file(&symbolic_link, 64).is_err());
        std::fs::remove_file(symbolic_link).unwrap();

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(read_stable_public_file(&path, 64).is_err());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_string_requires_owner_only_permissions_and_one_regular_link() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = std::env::temp_dir().join(format!(
            "praxis-relay-private-file-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("monitoring-token");
        std::fs::write(&path, b"0123456789abcdef0123456789abcdef").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_stable_private_string(&path, 64).unwrap().as_str(),
            "0123456789abcdef0123456789abcdef"
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_stable_private_string(&path, 64).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let hard_link = directory.join("monitoring-token-hard-link");
        std::fs::hard_link(&path, &hard_link).unwrap();
        assert!(read_stable_private_string(&path, 64).is_err());
        std::fs::remove_file(hard_link).unwrap();

        let symbolic_link = directory.join("monitoring-token-link");
        symlink(&path, &symbolic_link).unwrap();
        assert!(read_stable_private_string(&symbolic_link, 64).is_err());
        std::fs::remove_file(symbolic_link).unwrap();

        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
