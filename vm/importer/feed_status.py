"""Shared helper for recording external-feed sync status (surfaced on /sources)."""
import time


def record_feed_status(conn, name, label, record_count, status, message, interval_seconds, now=None):
    """Upsert a row into feed_status.

    - `last_run` is always set to `now`.
    - `last_success` is set to `now` only if status == "ok"; otherwise the
      previous `last_success` is preserved via COALESCE.
    - Does not commit — caller is responsible for conn.commit().
    """
    if now is None:
        now = int(time.time())
    last_success = now if status == "ok" else None
    conn.execute(
        """
        INSERT INTO feed_status (name, label, last_run, last_success, record_count, status, message, interval_seconds)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(name) DO UPDATE SET
            label = excluded.label,
            last_run = excluded.last_run,
            last_success = COALESCE(excluded.last_success, feed_status.last_success),
            record_count = excluded.record_count,
            status = excluded.status,
            message = excluded.message,
            interval_seconds = excluded.interval_seconds
        """,
        (name, label, now, last_success, record_count, status, message, interval_seconds),
    )
