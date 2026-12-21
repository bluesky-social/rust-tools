//! Resolution against a stand-in PLC directory.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use atproto_identity::{Did, Directory, DirectoryConfig};
use egress::AddressPolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const DOC: &str = r##"{"id":"{did}","alsoKnownAs":["at://alice.example.com","https://example.com/aliases/alice"],"service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://pds.example.com"}]}"##;

/// A PLC directory that answers any `did:plc:*` path with `doc` and counts hits.
/// `{did}` in the template is replaced with the DID from the request path, the
/// way a real directory answers per-DID.
async fn plc(doc: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let did = path.trim_start_matches('/');
                let body: String = doc.replace("{did}", did);
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (addr, hits)
}

fn directory(plc: SocketAddr) -> Directory {
    Directory::with_config(DirectoryConfig {
        plc_url: format!("http://{plc}/").parse().expect("url"),
        ttl: Duration::from_secs(60),
        capacity: 32,
        address_policy: AddressPolicy::AllowAll,
        timeout: Duration::from_secs(5),
        allow_plaintext: true,
    })
    .expect("directory builds")
}

#[tokio::test]
async fn resolves_pds_and_caches() {
    let (addr, hits) = plc(DOC).await;
    let dir = directory(addr);
    let did = Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did");

    assert_eq!(
        dir.lookup_pds(&did).await.expect("resolves"),
        "https://pds.example.com"
    );
    assert_eq!(
        dir.lookup_pds(&did).await.expect("resolves from cache"),
        "https://pds.example.com"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "second lookup must come from the cache"
    );
    assert_eq!(dir.len(), 1);
    assert_eq!(
        dir.lookup_did(&did)
            .await
            .expect("cached identity")
            .also_known_as,
        [
            "at://alice.example.com",
            "https://example.com/aliases/alice"
        ]
    );
}

#[tokio::test]
async fn uses_the_supplied_egress_client() {
    let (addr, hits) = plc(DOC).await;
    let client = egress::Client::new(egress::ClientConfig {
        policy: AddressPolicy::AllowAll,
        allow_plaintext: true,
        ..Default::default()
    })
    .expect("client builds");
    // The supplied client, not these defaults, governs network policy.
    let dir = Directory::with_client(
        DirectoryConfig {
            plc_url: format!("http://{addr}/").parse().expect("url"),
            ..Default::default()
        },
        client,
    );
    let did = Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").unwrap();
    assert!(dir.lookup_did(&did).await.is_ok());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn purge_forces_a_refetch() {
    let (addr, hits) = plc(DOC).await;
    let dir = directory(addr);
    let did = Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did");

    dir.lookup_did(&did).await.expect("first");
    dir.purge(&did);
    dir.lookup_did(&did).await.expect("second");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "purge must invalidate the entry"
    );
}

#[tokio::test]
async fn rejects_a_document_for_a_different_did() {
    let (addr, _) = plc(r##"{"id":"did:plc:someoneelse","service":[]}"##).await;
    let dir = directory(addr);
    let did = Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did");
    let err = dir.lookup_did(&did).await.expect_err("must reject");
    assert!(
        err.to_string().contains("does not match"),
        "unexpected: {err}"
    );
}

#[tokio::test]
async fn missing_pds_is_an_error() {
    let (addr, _) = plc(r##"{"id":"did:plc:ewvi7nxzyoun6zhxrhs64oiz","service":[]}"##).await;
    let dir = directory(addr);
    let did = Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did");
    let err = dir.lookup_pds(&did).await.expect_err("must reject");
    assert!(
        err.to_string().contains("no PDS endpoint"),
        "unexpected: {err}"
    );
}

#[tokio::test]
async fn denies_private_hosts_under_the_default_policy() {
    // The default policy must refuse a DID document served from loopback, which
    // is what a self-hosted resolver pointed at an internal address looks like.
    let (addr, _) = plc(DOC).await;
    let dir = Directory::with_config(DirectoryConfig {
        plc_url: format!("http://{addr}/").parse().expect("url"),
        address_policy: AddressPolicy::DenyLocal,
        allow_plaintext: true,
        ..DirectoryConfig::default()
    })
    .expect("directory builds");
    let did = Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did");
    let err = dir.lookup_did(&did).await.expect_err("must refuse");
    let rendered = err.to_string();
    assert!(
        rendered.contains("refused") || rendered.contains("scheme"),
        "unexpected: {err}"
    );
}

#[tokio::test]
async fn purging_one_did_keeps_the_others_cached() {
    // `purge` is a takedown-shaped operation: it must not turn into a cache
    // flush that sends every other DID back to the directory.
    let (addr, hits) = plc(DOC).await;
    let dir = directory(addr);
    let a = Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did");
    let b = Did::parse("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").expect("did");

    dir.lookup_did(&a).await.expect("first");
    dir.lookup_did(&b).await.expect("second");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    dir.purge(&a);

    dir.lookup_did(&b).await.expect("b still cached");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "purging a must not refetch b"
    );

    dir.lookup_did(&a).await.expect("a refetched");
    assert_eq!(hits.load(Ordering::SeqCst), 3, "purging a must refetch a");
}

#[tokio::test]
async fn in_flight_resolution_before_purge_is_not_cached_or_resurrected() {
    // Regression test: an in-flight lookup that started before `purge(&a)` must
    // not write its stale answer back into the cache, where a later `purge(&b)`
    // would otherwise resurrect it or where it would overwrite a newer lookup.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let first_started = Arc::new(AtomicBool::new(false));
    let release_first = Arc::new(AtomicBool::new(false));

    let server_hits = hits.clone();
    let server_started = first_started.clone();
    let server_release = release_first.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let hit = server_hits.fetch_add(1, Ordering::SeqCst);
            let started = server_started.clone();
            let release = server_release.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let did = path.trim_start_matches('/');
                let endpoint = if hit == 0 {
                    started.store(true, Ordering::SeqCst);
                    while !release.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    "https://old-pds.example.com"
                } else {
                    "https://new-pds.example.com"
                };
                let body = format!(
                    r##"{{"id":"{did}","service":[{{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"{endpoint}"}}]}}"##
                );
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    let dir = Arc::new(directory(addr));
    let a = Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did");
    let b = Did::parse("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").expect("did");

    let dir_bg = dir.clone();
    let a_bg = a.clone();
    let in_flight = tokio::spawn(async move { dir_bg.lookup_pds(&a_bg).await });

    while !first_started.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Purge `a` while the first resolution is still in flight.
    dir.purge(&a);

    // Let the stale resolution finish and try to store its result.
    release_first.store(true, Ordering::SeqCst);
    assert_eq!(
        in_flight.await.expect("task").expect("stale caller answer"),
        "https://old-pds.example.com"
    );
    assert_eq!(
        dir.len(),
        0,
        "stale in-flight answer must not be written into the cache"
    );

    // Purging an unrelated DID must not resurrect the stale entry for `a`.
    dir.purge(&b);
    assert_eq!(
        dir.lookup_pds(&a).await.expect("fresh lookup"),
        "https://new-pds.example.com"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}
