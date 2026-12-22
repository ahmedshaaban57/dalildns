# Telling a stale cache apart from a resolver configuration difference

One observation can't do it. A single TTL looks the same whether it comes from
a cached copy or from configured data: both answers carry a TTL. dnsrel never
treats one TTL value as proof, and the report says so whenever a conclusion
rests on a single observation.

## What dnsrel looks at

For each vantage it splits the observations of a name into runs with the same
answer, then classifies each step between consecutive observations:

| Step | What it looks like | What it suggests |
|---|---|---|
| countdown | TTL fell by the elapsed time (± `ttl_tolerance_seconds`) | One stored copy is being served from a cache |
| constant | TTL unchanged while time passed | No counting cache: authoritative or non-caching source |
| re-fetch | Copy must have expired, same data came back with a fresh TTL | Resolver asked its source again and got the same answer |
| stale-served | Copy expired, same data came back with a stale-reply TTL (0, 30, …) that a fresh fetch couldn't produce | RFC 8767 serve-stale: refresh failed or is in progress |
| ambiguous | Post-expiry TTL is a stale-reply TTL but also within the published TTL | Can't tell re-fetch from stale serve. dnsrel says so and draws no conclusion |

## The observations that separate the two explanations

**Consistent with a stale cache** (RESOLVED_STALE_CACHE_LIKELY):
1. The old answer was seen at least twice, with its TTL counting down in step with the clock.
2. That predicts an expiry time, and the old answer was last seen fresh before it.
3. The new answer appeared at or after that time, usually with a full TTL.
4. Optionally, one stale-served old answer right after expiry. Unbound does this by default, as observed in the reference lab (docs/rea-findings.md, F3).

**Points to configuration** (UNEXPECTED_DIFFERENCE with the re-fetch argument):
- The differing answer survives a re-fetch: its copy expired, the resolver asked again, and got the same different data with a fresh TTL. A stale entry can't outlive its own expiry like that.
- Or the TTL is constant across observations, so nothing is ageing out.
- Or the answer changed *before* the cached copy was due to expire. Expiry doesn't explain that; a flush, restart or configuration change does.

## Further observations that settle it

dnsrel reports these as next steps, because they need access to the resolver
or more probing:

1. **Re-probe after the predicted expiry.** This is the cheapest decisive test. If the difference disappears right after the TTL runs out, it was a cache. If it survives a re-fetch, it's configuration.
2. **Query the resolver with RD=0 (non-recursive).** A cache hit is answered and a miss isn't, without changing the cache.
3. **Flush that one entry** (`unbound-control flush name`, or restart a CoreDNS cache) and re-probe. A cached answer disappears, configured data doesn't.
4. **Compare SOA serials** from each resolver, and the time of the last zone change. A change shortly before the divergence supports the cache explanation. Different serials that persist mean different zone versions or views.
5. **Query the authoritative server directly from both vantages.** If the authoritative answers already differ, it's split horizon at the source, not caching.
6. **Watch for stale serving** (SERVING_STALE). A TTL held at 0 or 30 well past expiry means the resolver can't refresh. That's an upstream reachability problem, which can look like a configuration difference.
