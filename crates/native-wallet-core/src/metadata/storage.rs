//! Commit ordering for encrypted metadata. Platform adapters provide durable
//! slots, a separate anchor, and an exclusive per-wallet transaction lock.

use super::{Book, Error, HEADER, Head, MAX_PLAINTEXT, Scope, TAG};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Anchor {
    /// Explicitly provisioned by the native wallet; not an absent credential.
    Empty,
    Committed(Head),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Slot {
    Even,
    Odd,
}

impl Slot {
    fn for_head(head: Head) -> Self {
        if head.generation % 2 == 0 {
            Self::Even
        } else {
            Self::Odd
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Unavailable,
    MissingAnchor,
    MissingRecord,
    Stale,
    Record(Error),
}

/// Adapter for an already exclusively locked wallet. The lock must cover
/// readers and writers in every native process, not just the renderer.
pub trait Transaction {
    fn read_anchor(&mut self) -> Result<Option<Anchor>, Failure>;
    fn read_slot(&mut self, slot: Slot, limit: usize) -> Result<Option<Vec<u8>>, Failure>;
    /// Replace only this slot. Return success only after data and the slot
    /// name are durable. The other slot must not be changed.
    fn write_slot_durable(&mut self, slot: Slot, data: &[u8]) -> Result<(), Failure>;
    /// Compare and replace the independent anchor durably without implicitly
    /// provisioning a missing anchor.
    fn advance_anchor(&mut self, expected: Anchor, next: Anchor) -> Result<(), Failure>;
}

pub fn load(scope: &Scope<'_>, store: &mut impl Transaction) -> Result<(Anchor, Book), Failure> {
    let anchor = store.read_anchor()?.ok_or(Failure::MissingAnchor)?;
    let book = match anchor {
        Anchor::Empty => Book::default(),
        Anchor::Committed(head) => {
            let bytes = store
                .read_slot(Slot::for_head(head), HEADER + MAX_PLAINTEXT + TAG)?
                .ok_or(Failure::MissingRecord)?;
            scope.open(&bytes, head).map_err(Failure::Record)?
        }
    };
    Ok((anchor, book))
}

pub fn update(
    scope: &Scope<'_>,
    store: &mut impl Transaction,
    expected: Anchor,
    edit: impl FnOnce(&mut Book) -> Result<(), Error>,
) -> Result<Anchor, Failure> {
    let (current, mut book) = load(scope, store)?;
    if current != expected {
        return Err(Failure::Stale);
    }
    edit(&mut book).map_err(Failure::Record)?;
    let (head, bytes) = scope
        .seal(
            &book,
            match current {
                Anchor::Empty => None,
                Anchor::Committed(head) => Some(head),
            },
        )
        .map_err(Failure::Record)?;
    store.write_slot_durable(Slot::for_head(head), &bytes)?;
    let next = Anchor::Committed(head);
    store.advance_anchor(current, next)?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{metadata::Annotation, recipient::Network, vault::Material};

    #[derive(Default)]
    struct Memory {
        anchor: Option<Anchor>,
        even: Option<Vec<u8>>,
        odd: Option<Vec<u8>>,
        fail_slot: bool,
        fail_commit: bool,
        lose_ack: bool,
        anchor_unavailable: bool,
        slot_reads: usize,
    }

    impl Memory {
        fn slot(&mut self, slot: Slot) -> &mut Option<Vec<u8>> {
            match slot {
                Slot::Even => &mut self.even,
                Slot::Odd => &mut self.odd,
            }
        }
    }

    impl Transaction for Memory {
        fn read_anchor(&mut self) -> Result<Option<Anchor>, Failure> {
            if self.anchor_unavailable {
                return Err(Failure::Unavailable);
            }
            Ok(self.anchor)
        }

        fn read_slot(&mut self, slot: Slot, limit: usize) -> Result<Option<Vec<u8>>, Failure> {
            self.slot_reads += 1;
            let bytes = self.slot(slot);
            if bytes.as_ref().is_some_and(|bytes| bytes.len() > limit) {
                return Err(Failure::Record(Error::Limit));
            }
            Ok(bytes.clone())
        }

        fn write_slot_durable(&mut self, slot: Slot, data: &[u8]) -> Result<(), Failure> {
            if self.fail_slot {
                *self.slot(slot) = Some(data[..8].to_vec());
                return Err(Failure::Unavailable);
            }
            *self.slot(slot) = Some(data.to_vec());
            Ok(())
        }

        fn advance_anchor(&mut self, expected: Anchor, next: Anchor) -> Result<(), Failure> {
            if self.anchor != Some(expected) {
                return Err(Failure::Stale);
            }
            if self.fail_commit {
                return Err(Failure::Unavailable);
            }
            self.anchor = Some(next);
            if self.lose_ack {
                return Err(Failure::Unavailable);
            }
            Ok(())
        }
    }

    fn with_two_generations(test: impl FnOnce(&Scope<'_>, &mut Memory, Anchor, Anchor)) {
        let material = Material {
            network: [2; 32],
            account: 0,
            entropy: [1; 32].into(),
        };
        let scope = Scope {
            material: &material,
            genesis: [3; 32],
            recipient_network: Network::Testnet,
            receiving: &[],
        };
        let mut store = Memory {
            anchor: Some(Anchor::Empty),
            ..Memory::default()
        };
        let first = update(&scope, &mut store, Anchor::Empty, |_| Ok(())).unwrap();
        let second = update(&scope, &mut store, first, annotate).unwrap();
        test(&scope, &mut store, first, second);
    }

    fn annotate(book: &mut Book) -> Result<(), Error> {
        book.annotations.insert(
            "aa".repeat(32),
            Annotation {
                label: "private".into(),
                note: String::new(),
            },
        );
        Ok(())
    }

    #[test]
    fn flushed_uncommitted_slot_does_not_replace_anchored_generation() {
        with_two_generations(|scope, store, _, second| {
            let Anchor::Committed(head) = second else {
                unreachable!()
            };
            let inactive = Slot::for_head(Head {
                generation: head.generation + 1,
                ..head
            });
            let before = store.slot(inactive).clone();
            store.fail_commit = true;
            assert_eq!(
                update(scope, store, second, |book| {
                    book.annotations.clear();
                    Ok(())
                }),
                Err(Failure::Unavailable)
            );
            assert_ne!(*store.slot(inactive), before);
            let (anchor, book) = load(scope, store).unwrap();
            assert_eq!(anchor, second);
            assert_eq!(book.annotations.len(), 1);
        });
    }

    #[test]
    fn advanced_anchor_wins_even_when_the_old_slot_remains() {
        with_two_generations(|scope, store, _, second| {
            store.lose_ack = true;
            assert_eq!(
                update(scope, store, second, |book| {
                    book.annotations.clear();
                    Ok(())
                }),
                Err(Failure::Unavailable)
            );
            let (anchor, book) = load(scope, store).unwrap();
            assert_ne!(anchor, second);
            assert!(book.annotations.is_empty());
            assert!(store.even.is_some() && store.odd.is_some());
        });
    }

    #[test]
    fn missing_committed_slot_never_reads_the_old_slot() {
        with_two_generations(|scope, store, _, second| {
            let Anchor::Committed(head) = second else {
                unreachable!()
            };
            *store.slot(Slot::for_head(head)) = None;
            store.slot_reads = 0;
            assert!(matches!(load(scope, store), Err(Failure::MissingRecord)));
            assert_eq!(store.slot_reads, 1);
        });
    }

    #[test]
    fn missing_marker_never_reads_slots() {
        with_two_generations(|scope, store, _, _| {
            store.anchor = None;
            store.slot_reads = 0;
            assert!(matches!(load(scope, store), Err(Failure::MissingAnchor)));
            assert_eq!(store.slot_reads, 0);
        });
    }

    #[test]
    fn unavailable_credential_store_never_reads_slots() {
        with_two_generations(|scope, store, _, _| {
            store.anchor_unavailable = true;
            store.slot_reads = 0;
            assert!(matches!(load(scope, store), Err(Failure::Unavailable)));
            assert_eq!(store.slot_reads, 0);
        });
    }

    #[test]
    fn interrupted_updates_and_lost_ack_preserve_the_committed_record() {
        let material = Material {
            network: [2; 32],
            account: 0,
            entropy: [1; 32].into(),
        };
        let scope = Scope {
            material: &material,
            genesis: [3; 32],
            recipient_network: Network::Testnet,
            receiving: &[],
        };
        let mut store = Memory::default();
        assert!(matches!(
            load(&scope, &mut store),
            Err(Failure::MissingAnchor)
        ));
        store.anchor = Some(Anchor::Empty);
        let first = update(&scope, &mut store, Anchor::Empty, |_| Ok(())).unwrap();
        let add = annotate;
        store.fail_slot = true;
        assert_eq!(
            update(&scope, &mut store, first, add),
            Err(Failure::Unavailable)
        );
        store.fail_slot = false;
        store.fail_commit = true;
        assert_eq!(
            update(&scope, &mut store, first, add),
            Err(Failure::Unavailable)
        );
        let (anchor, book) = load(&scope, &mut store).unwrap();
        assert_eq!(anchor, first);
        assert!(book.annotations.is_empty());
        store.fail_commit = false;
        store.lose_ack = true;
        assert_eq!(
            update(&scope, &mut store, first, add),
            Err(Failure::Unavailable)
        );
        assert_eq!(update(&scope, &mut store, first, add), Err(Failure::Stale));
        let (_, book) = load(&scope, &mut store).unwrap();
        assert_eq!(book.annotations.len(), 1);
        store.even = store.odd.clone();
        assert!(matches!(
            load(&scope, &mut store),
            Err(Failure::Record(Error::Integrity))
        ));
        store.anchor = None;
        assert!(matches!(
            load(&scope, &mut store),
            Err(Failure::MissingAnchor)
        ));
    }
}
