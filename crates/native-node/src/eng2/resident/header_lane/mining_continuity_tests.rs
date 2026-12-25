use super::super::production::search_control;
use super::*;
use crate::eng2::producer::{Batch, NonceCursor, SearchControl, search_fixture};

#[test]
fn resident_search_keeps_the_same_nonce_ranges_until_canonical_admission() {
    let hub = tests::hub();
    let parent = hub.tip().unwrap().1;
    let revision = hub.canonical_revision();
    let peer = [7; 32];
    let remote = tests::header(parent, 1, 3);
    let mut local = tests::header(parent, 1, 4);
    // No winner is possible in the exact ranges this bounded fixture searches.
    local.target = [0; 32];
    local.target[31] = 1;
    let seed = local.pow_seed().unwrap();
    assert!(
        (0..512).all(|nonce| !pow::meets_target(&pow::pow_hash(&seed, nonce, 0), &local.target))
    );
    let workers = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let mut cursor = NonceCursor::new(&workers);
    let search = |work: crate::eng2::producer::Work,
                  cursor: &mut NonceCursor,
                  on_poll: &(dyn Fn() + Sync)| {
        work.search_parallel(
            &workers,
            #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "linux-miner")))]
            crate::eng2::producer::mac_mining::Mode::Fast,
            cursor,
            || {
                on_poll();
                search_control(&hub, revision, false)
            },
        )
        .unwrap()
    };

    assert!(hub.offer(remote.clone(), peer).unwrap());
    let download = hub.advertised_download(peer).unwrap().unwrap();
    let polls = AtomicUsize::new(0);
    let (batch, attempts, _) = search(search_fixture(local), &mut cursor, &|| {
        if polls.fetch_add(1, Ordering::Relaxed) == 8 {
            download.received(512, 4096);
        }
    });
    let Batch::Paused(work) = batch else {
        panic!("header-only search must continue until body progress, then retain work");
    };
    assert_eq!(attempts, 8);
    assert_eq!(work.header().nonce, 0);
    assert_eq!(work.header().pow_seed().unwrap(), seed);
    assert_eq!(hub.tip().unwrap(), (0, parent));

    hub.completed(&remote).unwrap();
    assert_eq!(hub.tip().unwrap(), (0, parent));
    let (batch, attempts, _) = search(work, &mut cursor, &|| {});
    let Batch::Paused(work) = batch else {
        panic!("body completion alone must not switch the mining parent");
    };
    assert_eq!(attempts, 0);

    hub.rejected(&remote).unwrap();
    drop(download);
    let (batch, attempts, _) = search(work, &mut cursor, &|| {});
    let Batch::Pending(work) = batch else {
        panic!("the same parent must resume its partially searched batch");
    };
    assert_eq!(attempts, 248);
    assert_eq!(work.header().nonce, 256);
    assert_eq!(work.header().pow_seed().unwrap(), seed);

    assert_eq!(hub.search_gate(), SearchGate::Open);
    assert!(matches!(
        search_control(&hub, revision, true),
        SearchControl::Cancel
    ));
    let child = tests::header(remote.id().unwrap(), 2, 5);
    assert!(hub.offer(remote.clone(), peer).unwrap());
    assert!(hub.offer(child, peer).unwrap());
    assert_eq!(hub.search_gate(), SearchGate::Blocked);
    assert!(matches!(
        search_control(&hub, revision, false),
        SearchControl::Cancel
    ));
    hub.rejected(&remote).unwrap();

    // Model the revision bump from Hub::committed after authenticated
    // admission. Even an open gate cannot make old-parent work eligible.
    hub.canonical_revision.fetch_add(1, Ordering::Release);
    assert_eq!(hub.search_gate(), SearchGate::Open);
    let (batch, attempts, _) = search(work, &mut cursor, &|| {});
    assert!(matches!(batch, Batch::Cancelled));
    assert_eq!(attempts, 0);
}
