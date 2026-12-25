//! Wallet agreement rules for individually authenticated directory records.
//!
//! The transport supplies the authenticated source identity. The record
//! verifier supplies a comparable canonical record identity after validating
//! the signed page chain, record signature, and full address. A missing record does not count as
//! agreement.

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Observation<T> {
    Verified(T),
    Missing,
    Unavailable,
    Invalid,
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source<S> {
    Peer(S),
    Directory(S),
}

impl<S> Source<S> {
    fn identity(&self) -> &S {
        match self {
            Self::Peer(identity) | Self::Directory(identity) => identity,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgreementError {
    Propagating,
    Unavailable,
    Invalid,
    Conflict,
}

/// Desktop payments require a local record and two distinct corroborators.
/// The local identity never counts as independent corroboration.
pub fn desktop_recipient<'a, T: Eq, S: Eq>(
    local_identity: &S,
    local: &'a Observation<T>,
    corroborators: &[(Source<S>, Observation<T>)],
) -> Result<&'a T, AgreementError> {
    check_evidence(std::iter::once(local).chain(corroborators.iter().map(|(_, record)| record)))?;
    let expected = match local {
        Observation::Verified(record) => record,
        Observation::Missing => return Err(AgreementError::Propagating),
        _ => return Err(AgreementError::Unavailable),
    };
    require_matches(expected, corroborators, 2, |source| {
        source.identity() != local_identity
    })?;
    Ok(expected)
}

/// Browser payments require a verified match from every configured domain.
pub fn browser_recipient<T: Eq, S: Eq>(
    domains: &[(Source<S>, Observation<T>); 3],
) -> Result<&T, AgreementError> {
    let expected = check_evidence(domains.iter().map(|(_, record)| record))?
        .ok_or_else(|| incomplete(domains))?;
    require_matches(expected, domains, 3, |source| {
        matches!(source, Source::Directory(_))
    })?;
    Ok(expected)
}

/// A desktop confirmation counts actual peer identities, never HTTP mirrors.
pub fn desktop_publication<T: Eq, S: Eq>(
    expected: &T,
    observations: &[(Source<S>, Observation<T>)],
) -> Result<(), AgreementError> {
    require_matches(expected, observations, 3, |source| {
        matches!(source, Source::Peer(_))
    })
}

/// A browser confirmation needs two distinct configured domains. Any invalid
/// or conflicting reply from the third domain still rejects the confirmation.
pub fn browser_publication<T: Eq, S: Eq>(
    expected: &T,
    domains: &[(Source<S>, Observation<T>); 3],
) -> Result<(), AgreementError> {
    require_matches(expected, domains, 2, |source| {
        matches!(source, Source::Directory(_))
    })
}

fn check_evidence<'a, T: Eq + 'a>(
    observations: impl Iterator<Item = &'a Observation<T>>,
) -> Result<Option<&'a T>, AgreementError> {
    let mut expected = None;
    let mut invalid = false;
    for observation in observations {
        match observation {
            Observation::Verified(record) => {
                if expected.is_some_and(|previous| previous != record) {
                    return Err(AgreementError::Conflict);
                }
                expected = Some(record);
            }
            Observation::Conflict => return Err(AgreementError::Conflict),
            Observation::Invalid => invalid = true,
            Observation::Missing | Observation::Unavailable => {}
        }
    }
    if invalid {
        return Err(AgreementError::Invalid);
    }
    Ok(expected)
}

fn require_matches<T: Eq, S: Eq>(
    expected: &T,
    observations: &[(Source<S>, Observation<T>)],
    required: usize,
    eligible: impl Fn(&Source<S>) -> bool,
) -> Result<(), AgreementError> {
    if observations.iter().any(|(_, observation)| {
        matches!(observation, Observation::Conflict)
            || matches!(observation, Observation::Verified(record) if record != expected)
    }) {
        return Err(AgreementError::Conflict);
    }
    if observations
        .iter()
        .any(|(_, observation)| matches!(observation, Observation::Invalid))
    {
        return Err(AgreementError::Invalid);
    }
    let mut seen = Vec::new();
    for (source, record) in observations {
        if eligible(source)
            && matches!(record, Observation::Verified(_))
            && !seen.contains(&source.identity())
        {
            seen.push(source.identity());
        }
    }
    if seen.len() < required {
        return Err(incomplete(observations));
    }
    Ok(())
}

fn incomplete<T, S>(observations: &[(Source<S>, Observation<T>)]) -> AgreementError {
    if observations.is_empty()
        || observations
            .iter()
            .any(|(_, record)| matches!(record, Observation::Unavailable))
    {
        AgreementError::Unavailable
    } else {
        AgreementError::Propagating
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Observation::{Conflict, Invalid, Missing, Unavailable, Verified};
    use Source::{Directory, Peer};

    #[test]
    fn desktop_requires_local_record_and_two_distinct_corroborators() {
        let sources = [(Peer(1), Verified(7)), (Directory(2), Verified(7))];
        assert_eq!(
            desktop_recipient(&0, &Missing, &sources),
            Err(AgreementError::Propagating)
        );
        assert_eq!(
            desktop_recipient(&0, &Unavailable, &sources),
            Err(AgreementError::Unavailable)
        );
        assert_eq!(desktop_recipient(&0, &Verified(7), &sources), Ok(&7));
        assert_eq!(
            desktop_recipient(&1, &Verified(7), &sources),
            Err(AgreementError::Propagating)
        );
        let repeated = [(Peer(1), Verified(7)), (Directory(1), Verified(7))];
        assert_eq!(
            desktop_recipient(&0, &Verified(7), &repeated),
            Err(AgreementError::Propagating)
        );
    }

    #[test]
    fn desktop_checks_every_response_even_after_enough_matches() {
        let sources = [
            (Peer(1), Verified(7)),
            (Peer(2), Verified(7)),
            (Directory(3), Verified(8)),
        ];
        assert_eq!(
            desktop_recipient(&0, &Verified(7), &sources),
            Err(AgreementError::Conflict)
        );
    }

    #[test]
    fn desktop_publication_counts_three_peers_and_no_mirrors() {
        let mixed = [
            (Peer(1), Verified(7)),
            (Peer(2), Verified(7)),
            (Directory(3), Verified(7)),
        ];
        assert_eq!(
            desktop_publication(&7, &mixed),
            Err(AgreementError::Propagating)
        );
        let peers = [
            (Peer(1), Verified(7)),
            (Peer(2), Verified(7)),
            (Peer(3), Verified(7)),
        ];
        assert_eq!(desktop_publication(&7, &peers), Ok(()));
    }

    #[test]
    fn browser_requires_three_domains_to_pay_and_two_to_confirm_publication() {
        let waiting = [
            (Directory(1), Verified(7)),
            (Directory(2), Verified(7)),
            (Directory(3), Missing),
        ];
        assert_eq!(
            browser_recipient(&waiting),
            Err(AgreementError::Propagating)
        );
        assert_eq!(browser_publication(&7, &waiting), Ok(()));
        let complete = [
            (Directory(1), Verified(7)),
            (Directory(2), Verified(7)),
            (Directory(3), Verified(7)),
        ];
        assert_eq!(browser_recipient(&complete), Ok(&7));
        let duplicate = [
            (Directory(1), Verified(7)),
            (Directory(1), Verified(7)),
            (Directory(3), Missing),
        ];
        assert_eq!(
            browser_publication(&7, &duplicate),
            Err(AgreementError::Propagating)
        );
    }

    #[test]
    fn invalid_or_conflicting_third_domain_blocks_both_operations() {
        for (last, failure) in [
            (Invalid, AgreementError::Invalid),
            (Conflict, AgreementError::Conflict),
            (Verified(9), AgreementError::Conflict),
        ] {
            let sources = [
                (Directory(1), Verified(7)),
                (Directory(2), Verified(7)),
                (Directory(3), last),
            ];
            assert_eq!(browser_recipient(&sources), Err(failure));
            assert_eq!(browser_publication(&7, &sources), Err(failure));
        }
    }
}
