//! Small files the sidecar publishes for its companion on the shared `/run/vpn`
//! volume (`forwarded_port`, `netns`): atomic `0o644` writes that refuse
//! symlinks and other non-regular files, and removal that only touches regular
//! files.

use std::io::{ErrorKind, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically replaces `dest` with `contents` (mode `0o644`). `what` names the
/// file in error messages (for example `"port file"`). Refuses symlinks,
/// directories, FIFOs and other non-regular files at `dest`, and removes its
/// unique temporary sibling on any failure after creating it.
pub fn write_atomic(dest: &Path, contents: &[u8], what: &str) -> Result<(), String> {
    write_atomic_with(dest, contents, what, |from, to| std::fs::rename(from, to))
}

/// [`write_atomic`] with an injectable rename, for failure tests.
pub(crate) fn write_atomic_with<R>(
    dest: &Path,
    contents: &[u8],
    what: &str,
    rename_fn: R,
) -> Result<(), String>
where
    R: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    let Some(file_name) = dest.file_name() else {
        return Err(format!("invalid {what} path {}", dest.display()));
    };
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => {
            return Err(format!(
                "{what} {} must have a parent directory",
                dest.display()
            ))
        }
    };

    match std::fs::symlink_metadata(dest) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(format!(
                "refusing to overwrite non-regular {what} {}",
                dest.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {what} {}: {e}", dest.display())),
    }

    std::fs::create_dir_all(parent)
        .map_err(|e| format!("create {what} directory {}: {e}", parent.display()))?;

    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{}.tmp.{}.{seq}",
        file_name.to_string_lossy(),
        std::process::id()
    ));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o644);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| open_error(&tmp, parent, what, &e))?;

    let res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        rename_fn(&tmp, dest)?;
        Ok(())
    })();

    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {what} {}: {e}", dest.display()));
    }
    Ok(())
}

fn open_error(tmp: &Path, parent: &Path, what: &str, e: &std::io::Error) -> String {
    let mut msg = format!("create temp {what} {}: {e}", tmp.display());
    if e.kind() == ErrorKind::PermissionDenied {
        #[cfg(unix)]
        if let Ok(meta) = std::fs::metadata(parent) {
            use std::os::unix::fs::MetadataExt as _;
            msg.push_str(&permission_hint(
                parent,
                meta.uid(),
                meta.gid(),
                meta.mode(),
            ));
        }
    }
    msg
}

/// Explains a `PermissionDenied` on the shared folder: the sidecar runs as
/// root without `CAP_DAC_OVERRIDE`, so it can only write a folder root owns
/// (or one that grants write to all).
pub(crate) fn permission_hint(dir: &Path, uid: u32, gid: u32, mode: u32) -> String {
    format!(
        "; {} is owned by uid {uid} gid {gid} mode {:04o} and the sidecar (root without \
         CAP_DAC_OVERRIDE) cannot write it: mount a Docker named volume at {} (see README) \
         instead of a host folder owned by another user",
        dir.display(),
        mode & 0o7777,
        dir.display()
    )
}

/// Removes `dest` only if it is absent or a regular file. Never removes
/// symlinks, directories, FIFOs or other non-regular entries.
pub fn remove_regular(dest: &Path, what: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(dest) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("stat {what} {}: {e}", dest.display())),
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(format!(
                "refusing to remove non-regular {what} {}",
                dest.display()
            ));
        }
        Ok(_) => {}
    }
    match std::fs::remove_file(dest) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove {what} {}: {e}", dest.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_hint_names_owner_mode_and_the_fix() {
        let hint = permission_hint(Path::new("/run/vpn"), 99, 100, 0o40755);
        assert_eq!(
            hint,
            "; /run/vpn is owned by uid 99 gid 100 mode 0755 and the sidecar (root without \
             CAP_DAC_OVERRIDE) cannot write it: mount a Docker named volume at /run/vpn (see \
             README) instead of a host folder owned by another user"
        );
    }
}
