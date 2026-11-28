> Authored by Claude Code, not generated in Kiro.

# M1 Foundation: design

- `core/canonical.py`: sorted-key compact UTF-8 JSON with a pre-walk type check; `canonical_hash` = SHA-256.
- `core/schemas.py`: frozen, `extra="forbid"` Pydantic models; ASCII identifier pattern; UTC-normalized aware datetimes; JSON objects size-bounded via canonical encoding.
- `core/db.py`: one SQLite connection serialized by an RLock; `BEGIN IMMEDIATE` transactions; ordered migrations in `core/migrations.py`.
- `blackbox/store.py`: `event_hash = SHA256("agentshield/event/v1\0" || canonical(record))`; genesis prev hash is 64 zeros; triggers block UPDATE/DELETE; verification recomputes from stored text.
- `api/`: app factory with lifespan (migrate, token bootstrap, `system.started` event), error envelope, operator bearer token compared by digest.
