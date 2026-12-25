//! Fixed-width owner-local lookup request and bounded reply.
//! Callers derive the 32-byte fingerprint with the shared address validator.

type Id = [u8; 32];
const RECORD_BYTES: usize = 2350;
const MAX_CORROBORATING_PEERS: usize = 32;

const VERSION: u8 = 3;
pub const REQUEST_BYTES: usize = 33;
pub const MAX_REPLY_BYTES: usize = 4 + RECORD_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMessage;

pub fn request(fingerprint: Id) -> [u8; REQUEST_BYTES] {
    let mut bytes = [VERSION; REQUEST_BYTES];
    bytes[1..].copy_from_slice(&fingerprint);
    bytes
}

pub fn decode_request(bytes: &[u8]) -> Result<Id, InvalidMessage> {
    let Some((&VERSION, fingerprint)) = bytes.split_first() else {
        return Err(InvalidMessage);
    };
    fingerprint.try_into().map_err(|_| InvalidMessage)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reply<'a> {
    Found {
        signed_record: &'a [u8],
        distinct_peers: u8,
        count_is_lower_bound: bool,
    },
    Absent,
    Syncing,
    Quarantined,
}

impl<'a> Reply<'a> {
    pub fn found(signed_record: &'a [u8], distinct_peers: usize) -> Result<Self, InvalidMessage> {
        if signed_record.len() != RECORD_BYTES || distinct_peers > MAX_CORROBORATING_PEERS {
            return Err(InvalidMessage);
        }
        Ok(Self::Found {
            signed_record,
            distinct_peers: distinct_peers as u8,
            count_is_lower_bound: distinct_peers == MAX_CORROBORATING_PEERS,
        })
    }

    pub fn decode(bytes: &'a [u8]) -> Result<Self, InvalidMessage> {
        match bytes {
            [VERSION, 0, count, bound, record @ ..] => {
                let found = Self::found(record, usize::from(*count))?;
                if *bound != u8::from(usize::from(*count) == MAX_CORROBORATING_PEERS) {
                    return Err(InvalidMessage);
                }
                Ok(found)
            }
            [VERSION, 1, 0, 0] => Ok(Self::Absent),
            [VERSION, 2, 0, 0] => Ok(Self::Syncing),
            [VERSION, 3, 0, 0] => Ok(Self::Quarantined),
            _ => Err(InvalidMessage),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, InvalidMessage> {
        match self {
            Self::Found {
                signed_record,
                distinct_peers,
                count_is_lower_bound,
            } => {
                let expected = Self::found(signed_record, usize::from(*distinct_peers))?;
                if *self != expected {
                    return Err(InvalidMessage);
                }
                let mut bytes = Vec::with_capacity(MAX_REPLY_BYTES);
                bytes.extend_from_slice(&[
                    VERSION,
                    0,
                    *distinct_peers,
                    u8::from(*count_is_lower_bound),
                ]);
                bytes.extend_from_slice(signed_record);
                Ok(bytes)
            }
            Self::Absent => Ok(vec![VERSION, 1, 0, 0]),
            Self::Syncing => Ok(vec![VERSION, 2, 0, 0]),
            Self::Quarantined => Ok(vec![VERSION, 3, 0, 0]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_is_exact_and_distinguishes_blocked_from_missing() {
        let fingerprint = [6; 32];
        let request = request(fingerprint);
        assert_eq!(decode_request(&request), Ok(fingerprint));
        assert_eq!(decode_request(&request[..32]), Err(InvalidMessage));
        assert_eq!(decode_request(&[0; REQUEST_BYTES]), Err(InvalidMessage));
        let signed = [9; RECORD_BYTES];
        for reply in [
            Reply::found(&signed, 0).unwrap(),
            Reply::found(&signed, 3).unwrap(),
            Reply::found(&signed, MAX_CORROBORATING_PEERS).unwrap(),
            Reply::Absent,
            Reply::Syncing,
            Reply::Quarantined,
        ] {
            let mut bytes = reply.encode().unwrap();
            assert_eq!(Reply::decode(&bytes), Ok(reply));
            bytes.push(0);
            assert_eq!(Reply::decode(&bytes), Err(InvalidMessage));
        }
        assert_eq!(Reply::decode(&[VERSION, 3, 1, 0]), Err(InvalidMessage));
        let mut saturated = Reply::found(&signed, MAX_CORROBORATING_PEERS)
            .unwrap()
            .encode()
            .unwrap();
        saturated[3] = 0;
        assert_eq!(Reply::decode(&saturated), Err(InvalidMessage));
    }
    #[cfg(unix)]
    #[test]
    fn owner_socket_preserves_the_exact_signed_reply_and_rejects_untrusted_paths() {
        use std::{
            fs,
            io::{Read, Write},
            os::unix::{
                fs::{MetadataExt, PermissionsExt, symlink},
                net::UnixListener,
            },
            time::Duration,
        };

        let root = std::path::Path::new("/tmp")
            .canonicalize()
            .unwrap()
            .join(format!("sw-lookup-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let directory = root.join("eng2-directory");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("lookup.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        let fingerprint = [6; 32];
        let record = [9; RECORD_BYTES];
        let reply = Reply::found(&record, 3).unwrap().encode().unwrap();
        assert_eq!(
            query(&root, fingerprint).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        // Keep the negative case independent of the file creation mode.
        assert_eq!(
            fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let owner = fs::symlink_metadata(&directory).unwrap().uid();
        assert_eq!(
            query_socket(&path, owner ^ 1, fingerprint)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied,
        );
        std::thread::scope(|scope| {
            let reply = &reply;
            scope.spawn(|| {
                for _ in 0..2 {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut received = [0; REQUEST_BYTES];
                    stream.read_exact(&mut received).unwrap();
                    assert_eq!(decode_request(&received), Ok(fingerprint));
                    stream.write_all(reply).unwrap();
                }
            });
            assert_eq!(query(&root, fingerprint).unwrap(), *reply);
            assert_eq!(query_socket(&path, owner, fingerprint).unwrap(), *reply);
        });
        fs::rename(&path, directory.join("peer.sock")).unwrap();
        symlink("peer.sock", &path).unwrap();
        assert_eq!(
            query(&root, fingerprint).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
}

#[cfg(unix)]
mod socket_path;
#[cfg(unix)]
pub use socket_path::{prepare_runtime_socket, runtime_socket_path, validate_socket_path};

/// Query the selected resident, including older versions using the store socket.
#[cfg(unix)]
pub fn query(store: &std::path::Path, fingerprint: Id) -> std::io::Result<Vec<u8>> {
    use std::{fs, io, os::unix::fs::MetadataExt};

    let owner = fs::symlink_metadata(store)?;
    if !owner.is_dir() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let path = runtime_socket_path(store, owner.uid())?;
    match query_socket(&path, owner.uid(), fingerprint) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) => {}
        result => return result,
    }
    query_socket(
        &store.canonicalize()?.join("eng2-directory/lookup.sock"),
        owner.uid(),
        fingerprint,
    )
}

/// Query the exact owner-private socket selected for a managed resident.
#[cfg(unix)]
pub fn query_socket(
    path: &std::path::Path,
    owner_uid: u32,
    fingerprint: Id,
) -> std::io::Result<Vec<u8>> {
    use std::{
        fs,
        io::{self, Read, Write},
        os::unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
        time::Duration,
    };

    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    validate_socket_path(path)?;
    let directory = path.parent().ok_or_else(denied)?;
    socket_path::private_directory(directory, owner_uid)?;
    let parent = fs::symlink_metadata(directory)?;
    let socket = fs::symlink_metadata(path)?;
    if !socket.file_type().is_socket()
        || socket.uid() != owner_uid
        || socket.mode() & 0o777 != 0o600
    {
        return Err(denied());
    }
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_millis(400)))?;
    stream.set_write_timeout(Some(Duration::from_millis(400)))?;
    stream.write_all(&request(fingerprint))?;
    let mut bytes = Vec::new();
    // A regular resident replies once and closes. Limit both frame length and
    // the time available per header/record read, even on a restarted listener.
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    bytes.extend_from_slice(&header);
    if header[1] == 0 {
        let mut record = [0; RECORD_BYTES];
        stream.read_exact(&mut record)?;
        bytes.extend_from_slice(&record);
    }
    if stream.read(&mut [0])? != 0 || Reply::decode(&bytes).is_err() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let after = fs::symlink_metadata(path)?;
    let parent_after = fs::symlink_metadata(directory)?;
    if (socket.dev(), socket.ino()) != (after.dev(), after.ino())
        || (parent.dev(), parent.ino()) != (parent_after.dev(), parent_after.ino())
    {
        return Err(denied());
    }
    Ok(bytes)
}
