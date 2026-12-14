// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn concurrent_misses_share_one_load_and_reuse_it() {
    let cache = Arc::new(SingleFlightCache::<u32>::new(Duration::from_secs(60)));
    let loads = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let cache = cache.clone();
        let loads = loads.clone();
        tasks.push(tokio::spawn(async move {
            cache
                .get_or_load("k", false, || async {
                    loads.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Ok::<_, ()>(7)
                })
                .await
                .unwrap()
                .0
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), 7);
    }
    assert_eq!(loads.load(Ordering::SeqCst), 1, "one scan for eight concurrent misses");
    let (value, cached) = cache
        .get_or_load("k", false, || async { Ok::<_, ()>(9) })
        .await
        .unwrap();
    assert_eq!((value, cached), (7, true));
}

#[tokio::test]
async fn expiry_bypass_and_stale_on_error() {
    let cache = SingleFlightCache::<u32>::new(Duration::from_millis(20));
    assert_eq!(cache.get_or_load("k", false, || async { Ok::<_, ()>(1) }).await.unwrap(), (1, false));
    // bypass refreshes even while fresh
    assert_eq!(cache.get_or_load("k", true, || async { Ok::<_, ()>(2) }).await.unwrap(), (2, false));
    tokio::time::sleep(Duration::from_millis(30)).await;
    // expired + failing refresh: last good value, flagged cached
    assert_eq!(cache.get_or_load("k", false, || async { Err::<u32, _>("down") }).await.unwrap(), (2, true));
    // no prior value: the error surfaces
    assert_eq!(cache.get_or_load("other", false, || async { Err::<u32, _>("down") }).await, Err("down"));
}

#[tokio::test]
async fn key_count_is_bounded() {
    let cache = SingleFlightCache::<usize>::new(Duration::from_secs(60));
    for i in 0..(MAX_KEYS + 10) {
        let key = format!("svc-{i}");
        cache.get_or_load(&key, false, || async move { Ok::<_, ()>(i) }).await.unwrap();
    }
    assert!(cache.entries.lock().unwrap().len() <= MAX_KEYS);
    assert!(cache.flights.lock().unwrap().len() <= MAX_KEYS);
}

#[tokio::test]
async fn arc_snapshot_reuse_avoids_cloning_and_shares_pointer() {
    // Deliberately does NOT implement Clone — proves at compile time that
    // `get_or_load_arc` never clones the underlying catalog payload!
    #[derive(Debug, PartialEq, Eq)]
    struct LargeMetricCatalog {
        names: Vec<String>,
    }

    let cache = Arc::new(SingleFlightCache::<LargeMetricCatalog>::new(
        Duration::from_secs(60),
    ));
    let loads = Arc::new(AtomicUsize::new(0));

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let cache = Arc::clone(&cache);
        let loads = Arc::clone(&loads);
        tasks.push(tokio::spawn(async move {
            cache
                .get_or_load_arc("tenant-a\u{1f}checkout\u{1f}24", false, || async {
                    loads.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    Ok::<_, ()>(LargeMetricCatalog {
                        names: (0..1_000).map(|i| format!("http.metric.{i}")).collect(),
                    })
                })
                .await
                .unwrap()
        }));
    }

    let mut snapshots = Vec::new();
    for task in tasks {
        snapshots.push(task.await.unwrap());
    }
    assert_eq!(loads.load(Ordering::SeqCst), 1);

    let first = &snapshots[0].0;
    assert_eq!(first.names.len(), 1_000);
    for (snap, _) in &snapshots[1..] {
        assert!(
            Arc::ptr_eq(first, snap),
            "concurrent callers must share the exact same Arc<Catalog> snapshot"
        );
    }

    // Subsequent cache hit must return the exact same Arc without invoking loader.
    let (hit, from_cache) = cache
        .get_or_load_arc("tenant-a\u{1f}checkout\u{1f}24", false, || async {
            loads.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(LargeMetricCatalog { names: vec![] })
        })
        .await
        .unwrap();
    assert!(from_cache);
    assert!(Arc::ptr_eq(first, &hit));
    assert_eq!(loads.load(Ordering::SeqCst), 1);

    // Direct fresh Arc getter reuses the exact same snapshot.
    let direct = cache
        .get_fresh_arc("tenant-a\u{1f}checkout\u{1f}24")
        .expect("fresh arc snapshot present");
    assert!(Arc::ptr_eq(first, &direct));

    // Explicit bypass replaces the Arc snapshot with a freshly built one.
    let (refreshed, from_cache) = cache
        .get_or_load_arc("tenant-a\u{1f}checkout\u{1f}24", true, || async {
            loads.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(LargeMetricCatalog {
                names: vec!["metric.new".to_string()],
            })
        })
        .await
        .unwrap();
    assert!(!from_cache);
    assert!(!Arc::ptr_eq(first, &refreshed));
    assert_eq!(refreshed.names, vec!["metric.new".to_string()]);
    assert_eq!(loads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn arc_stale_on_error_and_lru_eviction_preserve_hot_entry() {
    #[derive(Debug, PartialEq, Eq)]
    struct CatalogData(usize);

    // 1. Stale-on-error returns exact same Arc snapshot when refresh fails after expiry.
    let short_cache = SingleFlightCache::<CatalogData>::new(Duration::from_millis(15));
    let (initial, cached) = short_cache
        .get_or_load_arc("hot-key", false, || async { Ok::<_, &str>(CatalogData(42)) })
        .await
        .unwrap();
    assert!(!cached);
    tokio::time::sleep(Duration::from_millis(25)).await;
    let (stale, from_cache) = short_cache
        .get_or_load_arc("hot-key", false, || async { Err::<CatalogData, _>("boom") })
        .await
        .unwrap();
    assert!(from_cache);
    assert!(
        Arc::ptr_eq(&initial, &stale),
        "stale-on-error fallback must serve exact cached Arc snapshot"
    );

    // 2. LRU eviction drops untouched oldest key while preserving a hot earlier key.
    let cache = SingleFlightCache::<CatalogData>::new(Duration::from_secs(60));
    for i in 0..MAX_KEYS {
        let key = format!("k-{i}");
        cache
            .get_or_load_arc(&key, false, || async move { Ok::<_, ()>(CatalogData(i)) })
            .await
            .unwrap();
    }
    // Touch k-0 so k-1 becomes the least-recently-used entry.
    let k0 = cache.get_fresh_arc("k-0").expect("k-0 should be cached");
    // Insert one more key to trigger single-entry LRU eviction.
    cache
        .get_or_load_arc("k-overflow", false, || async { Ok::<_, ()>(CatalogData(999)) })
        .await
        .unwrap();
    assert_eq!(cache.len(), MAX_KEYS);
    let k0_after = cache
        .get_fresh_arc("k-0")
        .expect("recently accessed k-0 must survive LRU eviction");
    assert!(Arc::ptr_eq(&k0, &k0_after));
    assert!(
        cache.get_fresh_arc("k-1").is_none(),
        "untouched LRU key k-1 should be the evicted entry"
    );
}
