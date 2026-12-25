//! Owner-private, read-only directory queries. No TCP listener or query log.

use std::{
    io,
    os::unix::net::UnixStream,
    path::Path,
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::{
    eng2::transport::directory::{
        lookup::{self, Reply},
        replica::Replica,
    },
    p2p::{Cancellation, Deadline},
};

use super::submission;

const POLL: Duration = Duration::from_millis(10);
const REQUEST_LIMIT: Duration = Duration::from_millis(250);

pub(super) type ReplicaSlot = Arc<Mutex<Option<Replica>>>;

pub(super) struct Socket {
    stop: Cancellation,
    worker: Option<JoinHandle<()>>,
}

impl Socket {
    pub(super) fn bind(path: &Path, replica: ReplicaSlot) -> Result<Self, String> {
        let (listener, file) = submission::bind(path)?;
        let stop = Cancellation::default();
        let cancellation = stop.clone();
        let worker = thread::Builder::new()
            .name("eng2-directory-lookup".into())
            .spawn(move || {
                let _file = file;
                while !cancellation.is_cancelled() {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let deadline =
                                Deadline::cancellable(REQUEST_LIMIT, cancellation.clone());
                            let _ = respond(stream, &replica, &deadline);
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(POLL)
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            })
            .map_err(|_| "directory lookup worker unavailable")?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn respond(
    mut stream: UnixStream,
    replica: &Mutex<Option<Replica>>,
    deadline: &Deadline,
) -> io::Result<()> {
    stream.set_read_timeout(Some(POLL))?;
    stream.set_write_timeout(Some(POLL))?;
    let mut request = [0; lookup::REQUEST_BYTES];
    submission::read_all(&mut stream, &mut request, deadline)?;
    let fingerprint = lookup::decode_request(&request).map_err(|_| io::ErrorKind::InvalidData)?;
    let reply = replica
        .try_lock()
        .ok()
        .and_then(|slot| slot.as_ref()?.lookup(&fingerprint).ok()?.encode().ok())
        .map_or_else(|| Reply::Syncing.encode(), Ok)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    submission::write_all(&mut stream, &reply, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::{Read, Write},
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let mut random = [0; 12];
            getrandom::fill(&mut random).unwrap();
            // Keep the Unix socket address short even when TMPDIR is deeply nested.
            let path = Path::new("/tmp")
                .canonicalize()
                .unwrap()
                .join(format!("sdl-{}", crate::local::hex(&random)));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn owner_socket_answers_without_directory_mutation() {
        let scratch = Scratch::new();
        let socket_path = scratch.0.join("lookup");
        let journal = scratch.0.join("directory.redb");
        let replica = Arc::new(Mutex::new(Some(
            Replica::open(&journal, [9; 32], &|_| None).unwrap(),
        )));
        let initial = replica.lock().unwrap().as_ref().unwrap().cursor();
        let socket = Socket::bind(&socket_path, replica.clone()).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&socket_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let mut client = UnixStream::connect(&socket_path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        client.write_all(&lookup::request([3; 32])).unwrap();
        let mut reply = Vec::new();
        client
            .take(lookup::MAX_REPLY_BYTES as u64 + 1)
            .read_to_end(&mut reply)
            .unwrap();
        assert_eq!(Reply::decode(&reply), Ok(Reply::Syncing));
        assert_eq!(replica.lock().unwrap().as_ref().unwrap().cursor(), initial);

        drop(socket);
        assert!(!socket_path.exists());
    }
}
