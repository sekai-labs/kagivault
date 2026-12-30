# Rate limiting operations

Kagivault's built-in `InMemoryRateLimiter` is an in-process fixed-window
counter with expiry and a bounded key table.

## Behavior

- Each key's counter expires `window` seconds after its window starts.
- The table is capped at `100,000` keys by default (`InMemoryRateLimiter::new`
  sets an explicit cap). When the cap is reached, expired windows are pruned.
- If the table is full of active windows, requests for new keys fail closed
  with a rate-limited response. Active windows are never evicted, because
  evicting one would let a key flood reset another client's active limit.
- Counters and expiry state live only in process memory. They reset on restart
  and are not shared between server processes.

## Deployment constraint

Run a **single server replica** per database. Multiple replicas each enforce
their own in-memory counters, so an attacker can multiply the effective limit
by the number of replicas and restart resets all counters.

## Shared counters for multiple replicas

If horizontal scaling is required, replace the port implementation with
database-backed fixed-window counters committed before the request proceeds.
Proposed shape (not implemented):

- Table keyed by a SHA-256 digest of the rate-limit key (never the raw client
  identifier), storing `window_started_at`, `expires_at`, and `count`.
- Atomic upsert per request: reset the row when `now >= expires_at`, otherwise
  increment and compare against the limit.
- Periodic deletion of rows past `expires_at`; retain a database size cap and
  fail closed on storage errors.
- The same bounded-retry and fail-closed semantics as the in-memory limiter:
  storage failure rejects authentication attempts rather than bypassing the
  limit.
