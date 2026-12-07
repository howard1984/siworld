//! One bounded FIFO for mesh body sends on all authenticated sockets.

use crate::p2p::{Cancellation, Deadline, Error};
use std::{
    collections::VecDeque,
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

const MAX_QUEUE: usize = 512;
pub(super) const MAX_QUEUE_WAIT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct State {
    active: usize,
    next: u64,
    settings: Option<(usize, Duration)>,
    waiters: VecDeque<u64>,
}

#[derive(Default)]
pub(crate) struct Uploads {
    state: Mutex<State>,
    changed: Condvar,
}

impl Uploads {
    pub(crate) fn configure(&self, parallel: usize, wait: Duration) -> Result<(), Error> {
        if !(1..=8).contains(&parallel) || wait.is_zero() || wait > MAX_QUEUE_WAIT {
            return Err(Error::InvalidProtocol);
        }
        self.state.lock().map_err(|_| Error::Unavailable)?.settings = Some((parallel, wait));
        self.changed.notify_all();
        Ok(())
    }
    pub(super) fn acquire(
        self: &Arc<Self>,
        deadline: &Deadline,
        shutdown: &Cancellation,
        queued: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Option<Permit>, Error> {
        let mut state = self.state.lock().map_err(|_| Error::Unavailable)?;
        let (parallel, wait) = state.settings.unwrap_or((8, MAX_QUEUE_WAIT));
        let expiration = deadline.expires_at().min(Instant::now() + wait);
        if shutdown.is_cancelled() || deadline.check().is_err() {
            return Ok(None);
        }
        if state.waiters.is_empty() && state.active < parallel {
            state.active += 1;
            return Ok(Some(Permit(self.clone())));
        }
        if state.waiters.len() == MAX_QUEUE {
            return Ok(None);
        }
        state.next = state.next.checked_add(1).ok_or(Error::ResourceExhausted)?;
        let ticket = state.next;
        state.waiters.push_back(ticket);
        drop(state);
        let mut waiter = Waiter {
            owner: self,
            ticket,
        };
        queued()?;

        let mut state = self.state.lock().map_err(|_| Error::Unavailable)?;
        loop {
            let remaining = expiration.saturating_duration_since(Instant::now());
            if remaining.is_zero() || shutdown.is_cancelled() || deadline.check().is_err() {
                return Ok(None);
            }
            let parallel = state.settings.map_or(8, |(parallel, _)| parallel);
            if state.active < parallel && state.waiters.front() == Some(&ticket) {
                state.waiters.pop_front();
                state.active += 1;
                waiter.ticket = 0;
                self.changed.notify_all();
                return Ok(Some(Permit(self.clone())));
            }
            (state, _) = self
                .changed
                .wait_timeout(state, remaining.min(Duration::from_millis(250)))
                .map_err(|_| Error::Unavailable)?;
        }
    }
}

struct Waiter<'a> {
    owner: &'a Uploads,
    ticket: u64,
}
impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        if self.ticket != 0
            && let Ok(mut state) = self.owner.state.lock()
        {
            state.waiters.retain(|ticket| *ticket != self.ticket);
            self.owner.changed.notify_all();
        }
    }
}

pub(super) struct Permit(Arc<Uploads>);
impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.active -= 1;
            self.0.changed.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_upload_queue_is_shared_and_releases_cancelled_waiters() {
        let uploads = Arc::new(Uploads::default());
        let deadline = Deadline::new(Duration::from_secs(3));
        let mut permits = (0..8)
            .map(|_| {
                uploads
                    .acquire(&deadline, &Cancellation::default(), || {
                        panic!("early queue")
                    })
                    .unwrap()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let cancel = crate::p2p::Cancellation::default();
        let short = Deadline::cancellable(Duration::from_secs(3), cancel.clone());
        let waiting = uploads
            .acquire(&short, &Cancellation::default(), || {
                cancel.cancel();
                Ok(())
            })
            .unwrap();
        assert!(waiting.is_none());
        assert!(uploads.state.lock().unwrap().waiters.is_empty());

        let (queued, entered) = std::sync::mpsc::channel();
        let worker = uploads.clone();
        let next = std::thread::spawn(move || {
            worker
                .acquire(&deadline, &Cancellation::default(), || {
                    queued.send(()).unwrap();
                    Ok(())
                })
                .unwrap()
                .unwrap()
        });
        entered.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(uploads.state.lock().unwrap().active, 8);
        drop(permits.pop());
        let ninth = next.join().unwrap();
        assert_eq!(uploads.state.lock().unwrap().active, 8);
        drop(ninth);
        drop(permits);
        assert_eq!(uploads.state.lock().unwrap().active, 0);
    }
}
