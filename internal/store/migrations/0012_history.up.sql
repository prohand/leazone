-- Configuration history: one entry per user action, with the rows changed
-- (value before and after), to undo it. The replication journal (changelog)
-- only holds the new rows.

-- User action the current write transaction belongs to ('' = none): set by
-- store.DB for a request (see store.WithOp), read by the triggers. Only one
-- write transaction runs at a time, so two requests are never mixed.
ALTER TABLE repl_state ADD COLUMN op TEXT NOT NULL DEFAULT '';

-- Rows changed by actions in progress (filled by the triggers generated at
-- startup), moved to the entry when the action is recorded. Local.
CREATE TABLE history_pending (
    id    INTEGER PRIMARY KEY,
    op    TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    pos   INTEGER NOT NULL, -- journal position (changelog.seq)
    ts    INTEGER NOT NULL,
    tbl   TEXT NOT NULL,
    pk    TEXT NOT NULL,
    old   TEXT,             -- row before, NULL = created
    new   TEXT              -- row after, NULL = deleted
);
CREATE INDEX history_pending_op ON history_pending(op);

-- Written on the primary, copied to the other node as state.
CREATE TABLE history (
    id      TEXT PRIMARY KEY,
    epoch   INTEGER NOT NULL,
    pos     INTEGER NOT NULL, -- journal position of its last change: (epoch, pos) orders the entries
    ts      INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    actor   TEXT NOT NULL,
    ip      TEXT NOT NULL,
    action  TEXT NOT NULL,    -- same names as audit_log
    target  TEXT NOT NULL,
    tables  TEXT NOT NULL,    -- ',zones,records,'
    rows    INTEGER NOT NULL, -- number of rows changed
    changes TEXT NOT NULL,    -- JSON [{t, k, l, o, n}]: table, key, label, old row, new row
    blocked TEXT NOT NULL DEFAULT '', -- 'restore', 'size': can never be undone
    undoes  TEXT NOT NULL DEFAULT ''  -- JSON {ids, action, target, revert}: entries undone by this one
);
CREATE INDEX history_pos ON history(epoch, pos);
