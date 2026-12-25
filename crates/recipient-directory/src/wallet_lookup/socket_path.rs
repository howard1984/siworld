use std::{
    ffi::OsStr,
    fs, io,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt},
        net::SocketAddr,
    },
    path::{Path, PathBuf},
};

/// Check the filesystem address before invoking a platform bind or connect.
pub fn validate_socket_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory lookup socket requires an absolute filesystem path",
        ));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory lookup socket path contains a NUL byte",
        ));
    }
    SocketAddr::from_pathname(path).map(|_| ()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "directory lookup socket path exceeds the Unix socket limit ({} bytes)",
                path.as_os_str().as_encoded_bytes().len()
            ),
        )
    })
}

pub(super) fn private_directory(path: &Path, uid: u32) -> io::Result<()> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o700
        || path.canonicalize()? != path
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory lookup requires a canonical owner directory with mode 0700",
        ));
    }
    Ok(())
}

fn selected_path(store: &Path, uid: u32, runtime: Option<&OsStr>) -> io::Result<PathBuf> {
    let store = store.canonicalize()?;
    let metadata = store.symlink_metadata()?;
    if !metadata.is_dir() || metadata.uid() != uid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }

    let parent = if let Some(runtime) = runtime.filter(|path| !path.is_empty()) {
        let parent = PathBuf::from(runtime);
        if !parent.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "XDG_RUNTIME_DIR must be absolute",
            ));
        }
        private_directory(&parent, uid)?;
        parent
    } else {
        let base = Path::new("/tmp").canonicalize()?;
        let metadata = base.symlink_metadata()?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o1000 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "directory lookup requires a trusted system temporary directory",
            ));
        }
        base.join(format!("siw-dir-{uid}"))
    };

    let mut hasher = blake3::Hasher::new_derive_key("siworld directory lookup socket path v1");
    hasher.update(store.as_os_str().as_encoded_bytes());
    let id = hasher.finalize().to_hex();
    let path = parent.join(format!("siw-{}.sock", &id.as_str()[..32]));
    validate_socket_path(&path)?;
    Ok(path)
}

/// Compute the same socket address for the resident and its local clients.
pub fn runtime_socket_path(store: &Path, uid: u32) -> io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    let runtime = std::env::var_os("XDG_RUNTIME_DIR");
    #[cfg(not(target_os = "linux"))]
    let runtime: Option<std::ffi::OsString> = None;
    selected_path(store, uid, runtime.as_deref())
}

/// Prepare the private parent without replacing an existing entry.
pub fn prepare_runtime_socket(store: &Path, uid: u32) -> io::Result<PathBuf> {
    let path = runtime_socket_path(store, uid)?;
    let parent = path.parent().expect("validated absolute socket path");
    match fs::DirBuilder::new().mode(0o700).create(parent) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    private_directory(parent, uid)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::{
            fs::{PermissionsExt, symlink},
            net::UnixListener,
        },
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn long_stores_get_distinct_short_socket_paths() {
        let base = Path::new("/tmp").canonicalize().unwrap();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let scratch = base.join(format!("sdl-{nonce:x}"));
        fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(scratch.clone());
        let uid = scratch.symlink_metadata().unwrap().uid();
        let home = scratch.join("h".repeat(120));
        let first = home.join(".local/share/siworld-miner/node");
        let second = home.join("instances/second/node");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        let legacy = first.join("eng2-directory/lookup.sock");
        let error = validate_socket_path(&legacy).unwrap_err();
        assert!(error.to_string().contains("exceeds the Unix socket limit"));

        let runtime = scratch.join("run");
        fs::DirBuilder::new().mode(0o700).create(&runtime).unwrap();
        let options = Some(runtime.as_os_str());
        let one = selected_path(&first, uid, options).unwrap();
        let two = selected_path(&second, uid, options).unwrap();
        assert_eq!(one, selected_path(&first, uid, options).unwrap());
        assert_ne!(one, two);
        assert_eq!(one.parent(), Some(runtime.as_path()));
        assert!(UnixListener::bind(&one).is_ok());
        assert!(UnixListener::bind(&two).is_ok());

        let fallback = selected_path(&first, uid, None).unwrap();
        assert_eq!(
            fallback.parent(),
            Some(base.join(format!("siw-dir-{uid}")).as_path())
        );
        assert_eq!(fallback.file_name(), one.file_name());
        let linked = scratch.join("linked");
        symlink(&runtime, &linked).unwrap();
        assert!(selected_path(&first, uid, Some(linked.as_os_str())).is_err());
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(selected_path(&first, uid, options).is_err());
    }
}
