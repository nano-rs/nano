// SPDX-License-Identifier: AGPL-3.0-or-later

use std::sync::Arc;

use crate::query::{
    compiled_query_cache_stats, parse_query, parse_query_cached, CompiledQueryCache,
    COMPILED_QUERY_CACHE_CAPACITY, COMPILED_QUERY_CACHE_MAX_INPUT_BYTES,
};

#[test]
fn cached_parse_matches_uncached_ast_and_tracks_hit_miss_counters() {
    let cache = CompiledQueryCache::new();
    assert_eq!(cache.capacity(), COMPILED_QUERY_CACHE_CAPACITY);
    assert_eq!(cache.max_input_bytes(), COMPILED_QUERY_CACHE_MAX_INPUT_BYTES);

    let queries = [
        "class_uid=3002 status_id=2",
        r#"src_endpoint.ip="10.1.6.176" | stats count by actor.user.name | sort -count | head 50"#,
        "class_uid=1007 earliest=-24h latest=now | eval lower_proc=lower(process.name) | where count > 10",
        "// lead comment\nclass_uid=4003 /* block */ query.hostname=\"*.evil.test\" | timechart span=1h count",
        r#"device.hostname IN [class_uid=3002 | table device.hostname] | dedup device.hostname"#,
        r#"process.cmd_line=/powershell.*-enc/i | table device.hostname, process.cmd_line"#,
    ];

    for q in queries {
        let uncached = parse_query(q).expect("uncached parse should succeed");
        let first = cache.get_or_parse(q).expect("cached miss should parse");
        let second = cache.get_or_parse(q).expect("cached hit should succeed");
        assert_eq!(*first, uncached, "cached AST must equal uncached AST for {q}");
        assert_eq!(*second, uncached);
        assert!(
            Arc::ptr_eq(&first, &second),
            "cache hit must return exact same Arc<Query> without re-parsing"
        );
    }

    let stats = cache.stats();
    assert_eq!(stats.misses, queries.len() as u64);
    assert_eq!(stats.hits, queries.len() as u64);
    assert_eq!(stats.evictions, 0);
    assert_eq!(stats.bypasses, 0);
    assert_eq!(stats.entries, queries.len());

    // Invalid queries must return Err and never occupy cache entries.
    assert!(cache.get_or_parse("").is_err());
    assert!(cache.get_or_parse("| unknown_nonexistent_pipe_xyz ???").is_err());
    let stats_after_err = cache.stats();
    assert_eq!(stats_after_err.entries, queries.len());
    assert_eq!(stats_after_err.misses, queries.len() as u64 + 2);
}

#[test]
fn compiled_query_cache_true_lru_eviction_and_4096_cap() {
    // 1. Exact single-entry LRU eviction on a small cache (1 shard -> global exact order).
    let small = CompiledQueryCache::with_capacity(4);
    let q0 = "class_uid=3002 user.name=\"u0\"";
    let q1 = "class_uid=3002 user.name=\"u1\"";
    let q2 = "class_uid=3002 user.name=\"u2\"";
    let q3 = "class_uid=3002 user.name=\"u3\"";
    let q4 = "class_uid=3002 user.name=\"u4\"";

    let a0 = small.get_or_parse(q0).unwrap();
    let _a1 = small.get_or_parse(q1).unwrap();
    let _a2 = small.get_or_parse(q2).unwrap();
    let _a3 = small.get_or_parse(q3).unwrap();
    assert_eq!(small.len(), 4);

    // Promote q0 to MRU so q1 becomes the least-recently-used victim.
    let a0_hit = small.get_or_parse(q0).unwrap();
    assert!(Arc::ptr_eq(&a0, &a0_hit));

    // Inserting q4 must evict ONLY q1.
    let _a4 = small.get_or_parse(q4).unwrap();
    assert_eq!(small.len(), 4);
    assert_eq!(small.stats().evictions, 1);

    let a0_still = small.get_or_parse(q0).unwrap();
    assert!(Arc::ptr_eq(&a0, &a0_still), "promoted q0 must survive eviction");
    // Re-parsing evicted q1 is a miss and causes another eviction (of q2).
    let misses_before = small.stats().misses;
    let _a1_reloaded = small.get_or_parse(q1).unwrap();
    assert_eq!(small.stats().misses, misses_before + 1);

    // 2. Full production 4,096-entry sharded cache bounds occupancy and evicts cleanly.
    let full = CompiledQueryCache::new();
    let total_unique = COMPILED_QUERY_CACHE_CAPACITY + 904; // 5,000 unique queries
    for i in 0..total_unique {
        let q = format!("class_uid=1007 process.pid={i}");
        let ast = full.get_or_parse(&q).unwrap();
        if i == 0 || i == total_unique - 1 {
            assert_eq!(*ast, parse_query(&q).unwrap());
        }
    }
    let full_stats = full.stats();
    assert!(
        full_stats.entries <= COMPILED_QUERY_CACHE_CAPACITY,
        "entries {} exceeded cap {}",
        full_stats.entries,
        COMPILED_QUERY_CACHE_CAPACITY
    );
    assert!(
        full_stats.evictions >= (total_unique - COMPILED_QUERY_CACHE_CAPACITY) as u64,
        "expected >= {} evictions, got {}",
        total_unique - COMPILED_QUERY_CACHE_CAPACITY,
        full_stats.evictions
    );
    assert_eq!(full_stats.misses, total_unique as u64);
    assert_eq!(full_stats.hits, 0);
}

#[test]
fn compiled_query_cache_bypasses_queries_over_16_kib() {
    let cache = CompiledQueryCache::new();

    // Build a valid nPL query exceeding 16 KiB (e.g., an IN list of ~1,600 quoted IPs).
    let mut big_query = String::from("src_endpoint.ip IN (");
    let mut i = 0u32;
    while big_query.len() <= COMPILED_QUERY_CACHE_MAX_INPUT_BYTES + 256 {
        if i > 0 {
            big_query.push_str(", ");
        }
        big_query.push_str(&format!("\"10.{}.{}.{}\"", (i >> 16) & 255, (i >> 8) & 255, i & 255));
        i += 1;
    }
    big_query.push(')');
    assert!(big_query.len() > COMPILED_QUERY_CACHE_MAX_INPUT_BYTES);

    let uncached = parse_query(&big_query).expect("oversized IN list must still parse");
    let first = cache
        .get_or_parse(&big_query)
        .expect("bypassed query must parse cleanly");
    let second = cache
        .get_or_parse(&big_query)
        .expect("second bypassed query must parse cleanly");

    assert_eq!(*first, uncached);
    assert_eq!(*second, uncached);
    assert!(
        !Arc::ptr_eq(&first, &second),
        "oversized queries must bypass cache instead of retaining huge entries"
    );

    let stats = cache.stats();
    assert_eq!(stats.entries, 0);
    assert_eq!(stats.bypasses, 2);
    assert_eq!(stats.hits, 0);
    assert_eq!(stats.misses, 0);
}

#[test]
fn global_parse_query_cached_and_multithreaded_access() {
    let unique_q = "class_uid=4001 dst_endpoint.port=443 | stats count by src_endpoint.ip";
    let a = parse_query_cached(unique_q).unwrap();
    let b = parse_query_cached(unique_q).unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(*a, parse_query(unique_q).unwrap());
    assert!(compiled_query_cache_stats().entries >= 1);

    // Concurrent multi-threaded stress on a shared CompiledQueryCache.
    let shared = Arc::new(CompiledQueryCache::with_config(64, 8, COMPILED_QUERY_CACHE_MAX_INPUT_BYTES));
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let c = Arc::clone(&shared);
        handles.push(std::thread::spawn(move || {
            for iter in 0..50usize {
                let q = format!(
                    "class_uid=3002 user.name=\"user_{}\" | stats count",
                    (tid + iter) % 24
                );
                let ast = c.get_or_parse(&q).unwrap();
                assert_eq!(*ast, parse_query(&q).unwrap());
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let stats = shared.stats();
    assert!(stats.entries <= 64);
    assert!(stats.hits > 0, "expected concurrent cache hits");
    assert_eq!(stats.hits + stats.misses, 8 * 50);
}
