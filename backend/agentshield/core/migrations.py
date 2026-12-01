"""Ordered schema migrations. Append new versions; never edit applied ones."""

MIGRATIONS: tuple[tuple[int, tuple[str, ...]], ...] = (
    (
        1,
        (
            """CREATE TABLE events (
                seq INTEGER PRIMARY KEY,
                event_id TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                ts TEXT NOT NULL,
                correlation TEXT NOT NULL,
                payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL UNIQUE
            )""",
            # Guards against accidental edits; deliberate tampering is caught by the hash chain.
            """CREATE TRIGGER events_append_only_update BEFORE UPDATE ON events
               BEGIN SELECT RAISE(ABORT, 'events are append-only'); END""",
            """CREATE TRIGGER events_append_only_delete BEFORE DELETE ON events
               BEGIN SELECT RAISE(ABORT, 'events are append-only'); END""",
        ),
    ),
    (
        2,
        (
            """CREATE TABLE resources (
                key TEXT PRIMARY KEY,
                body TEXT NOT NULL,
                version INTEGER NOT NULL CHECK (version >= 1),
                deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1))
            )""",
            """CREATE TABLE relationships (
                source TEXT NOT NULL, relation TEXT NOT NULL, target TEXT NOT NULL,
                PRIMARY KEY (source, relation, target)
            )""",
            "CREATE TABLE state_meta (name TEXT PRIMARY KEY, value INTEGER NOT NULL)",
            "INSERT INTO state_meta (name, value) VALUES ('global_version', 0)",
            """CREATE TABLE transitions (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                action_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                delta TEXT,
                pre_hash TEXT NOT NULL,
                post_hash TEXT NOT NULL,
                global_version INTEGER NOT NULL,
                ts TEXT NOT NULL
            )""",
            """CREATE TABLE reservations (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                action_id TEXT NOT NULL UNIQUE,
                action TEXT NOT NULL,
                created_us INTEGER NOT NULL,
                expires_us INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (status IN
                    ('active', 'executing', 'released', 'expired', 'committed'))
            )""",
            "CREATE INDEX reservations_status ON reservations (status)",
            """CREATE TABLE reservation_locks (
                resource_key TEXT NOT NULL,
                action_id TEXT NOT NULL REFERENCES reservations (action_id),
                mode TEXT NOT NULL CHECK (mode IN ('read', 'write')),
                PRIMARY KEY (resource_key, action_id)
            )""",
            """CREATE TABLE observed (
                key TEXT PRIMARY KEY, body TEXT NOT NULL, observed_at TEXT NOT NULL
            )""",
            """CREATE TABLE snapshots (
                snapshot_id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                state TEXT NOT NULL,
                state_hash TEXT NOT NULL,
                global_version INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )""",
            """CREATE TABLE policy_versions (
                version TEXT PRIMARY KEY,
                policy_set TEXT NOT NULL,
                document TEXT NOT NULL,
                recorded_at TEXT NOT NULL
            )""",
        ),
    ),
    (
        3,
        (
            """CREATE TABLE agents (
                agent_id TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                credential_hash TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
                created_at TEXT NOT NULL
            )""",
            """CREATE TABLE tasks (
                task_id TEXT PRIMARY KEY,
                parent_task_id TEXT REFERENCES tasks (task_id),
                objective TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""",
            """CREATE TABLE contracts (
                contract_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                parent_contract_id TEXT,
                nonce TEXT NOT NULL UNIQUE,
                body TEXT NOT NULL,
                revoked_at TEXT,
                revoked_reason TEXT
            )""",
            """CREATE TABLE contract_usage (
                contract_id TEXT NOT NULL,
                usage_key TEXT NOT NULL,
                used INTEGER NOT NULL,
                PRIMARY KEY (contract_id, usage_key)
            )""",
            """CREATE TABLE actions (
                action_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                contract_id TEXT NOT NULL,
                body TEXT NOT NULL,
                status TEXT NOT NULL,
                decision TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE (agent_id, idempotency_key)
            )""",
        ),
    ),
    (
        4,
        ("ALTER TABLE actions ADD COLUMN approved INTEGER NOT NULL DEFAULT 0",),
    ),
    (
        5,
        (
            "ALTER TABLE actions ADD COLUMN waiting_on TEXT NOT NULL DEFAULT '[]'",
            "ALTER TABLE actions ADD COLUMN deferrals INTEGER NOT NULL DEFAULT 0",
        ),
    ),
    (
        6,
        (
            """CREATE TABLE segments (
                segment_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                trust TEXT NOT NULL CHECK (trust IN ('trusted', 'delegated', 'untrusted')),
                origin TEXT NOT NULL,
                task_id TEXT,
                owner TEXT,
                content TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                flags TEXT NOT NULL DEFAULT '[]',
                quarantined INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )""",
            "CREATE INDEX segments_task ON segments (task_id)",
            """CREATE TABLE deliveries (
                segment_id TEXT NOT NULL REFERENCES segments (segment_id),
                agent_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                delivered_at TEXT NOT NULL,
                PRIMARY KEY (segment_id, agent_id, task_id)
            )""",
            """CREATE TABLE memory (
                entry_id TEXT PRIMARY KEY,
                segment_id TEXT NOT NULL REFERENCES segments (segment_id),
                agent_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                key TEXT NOT NULL,
                provenance TEXT NOT NULL,
                trust TEXT NOT NULL,
                signature TEXT NOT NULL,
                quarantined INTEGER NOT NULL DEFAULT 0,
                reason TEXT,
                created_at TEXT NOT NULL
            )""",
        ),
    ),
    (
        7,
        (
            # Stores string-valued metadata. The first row written is 'environment', which
            # records which adapter was first loaded. Runtime.create refuses to start when the
            # configured environment differs from this value (fail closed).
            """CREATE TABLE text_meta (
                name TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )""",
        ),
    ),
)
