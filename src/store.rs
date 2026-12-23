//! What is stored, in SQLite. No addresses of clients: those are only in
//! memory (see [`crate::limits`]).

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};

use crate::report::{CLOCK_SKEW, Heartbeat, Key, Listing};
use crate::{DAY, HOUR, MINUTE};

/// A listing ends so long after its last report.
pub const LISTING_LIFETIME: i64 = 8 * DAY;
/// An instance counts as active so long after its last heartbeat.
pub const ACTIVE: i64 = 8 * DAY;
/// An instance is deleted so long after its last heartbeat.
pub const HEARTBEAT_LIFETIME: i64 = 90 * DAY;
/// A listing is shown so long after its last proof.
pub const PROOF_LIFETIME: i64 = DAY;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS heartbeats (
    instance TEXT PRIMARY KEY,
    last_timestamp INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    body TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS listings (
    instance TEXT PRIMARY KEY,
    public_key BLOB NOT NULL,
    last_timestamp INTEGER NOT NULL,
    reported INTEGER NOT NULL,
    body TEXT NOT NULL,
    address TEXT NOT NULL,
    tls INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    approved TEXT,             -- the fingerprint that was approved
    proven INTEGER,            -- when the address last proved to be the server
    trusted INTEGER,           -- whether its certificate was a trusted one
    next_check INTEGER NOT NULL,
    failures INTEGER NOT NULL DEFAULT 0,
    problem TEXT
) STRICT;
-- Removed listings, until none of their earlier requests can be replayed.
CREATE TABLE IF NOT EXISTS removed (
    instance TEXT PRIMARY KEY,
    last_timestamp INTEGER NOT NULL,
    at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS blocks (
    what TEXT PRIMARY KEY,     -- an instance ID or a host name
    reason TEXT NOT NULL,
    at INTEGER NOT NULL
) STRICT;
";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Heartbeat,
    Listing,
}

/// What became of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Stored,
    /// Not newer than the last one from this key.
    Replayed,
    Blocked,
}

/// A listing with what is known about it.
#[derive(Debug, Clone)]
pub struct Entry {
    pub instance: String,
    pub key: Key,
    pub listing: Listing,
    pub fingerprint: String,
    pub reported: i64,
    pub approved: bool,
    pub proven: Option<i64>,
    pub trusted: Option<bool>,
    pub failures: u32,
    pub problem: Option<String>,
}

#[derive(Debug)]
pub struct Store {
    db: Mutex<Connection>,
}

const COLUMNS: &str = "instance, public_key, body, fingerprint, reported, approved, proven, trusted, failures, problem";

fn entry(row: &Row<'_>) -> rusqlite::Result<Entry> {
    let body: String = row.get("body")?;
    let listing = serde_json::from_str(&body).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let fingerprint: String = row.get("fingerprint")?;
    Ok(Entry {
        instance: row.get("instance")?,
        key: Key::from_bytes(row.get("public_key")?),
        listing,
        approved: row.get::<_, Option<String>>("approved")?.as_ref() == Some(&fingerprint),
        fingerprint,
        reported: row.get("reported")?,
        proven: row.get("proven")?,
        trusted: row.get("trusted")?,
        failures: row.get("failures")?,
        problem: row.get("problem")?,
    })
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::with(db).with_context(|| format!("preparing {}", path.display()))
    }

    pub fn in_memory() -> Result<Self> {
        Self::with(Connection::open_in_memory()?)
    }

    fn with(db: Connection) -> Result<Self> {
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        // Deleted is overwritten, not only marked as free.
        db.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA secure_delete = ON;",
        )?;
        db.execute_batch(SCHEMA)?;
        Ok(Self { db: Mutex::new(db) })
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether this identity reported before.
    pub fn knows(&self, kind: Kind, instance: &str) -> Result<bool> {
        let sql = match kind {
            Kind::Heartbeat => "SELECT 1 FROM heartbeats WHERE instance = ?1",
            Kind::Listing => "SELECT 1 FROM listings WHERE instance = ?1",
        };
        Ok(self.db().prepare_cached(sql)?.exists([instance])?)
    }

    pub fn heartbeat(&self, beat: &Heartbeat, timestamp: i64, now: i64) -> Result<Outcome> {
        let body = serde_json::to_string(beat)?;
        let stored = self.db().execute(
            "INSERT INTO heartbeats VALUES (?1, ?2, ?3, ?3, ?4)
             ON CONFLICT (instance) DO UPDATE SET last_timestamp = ?2, last_seen = ?3, body = ?4
             WHERE last_timestamp < ?2",
            params![beat.instance, timestamp, now, body],
        )?;
        Ok(if stored == 1 {
            Outcome::Stored
        } else {
            Outcome::Replayed
        })
    }

    pub fn put_listing(
        &self,
        listing: &Listing,
        key: &Key,
        timestamp: i64,
        now: i64,
    ) -> Result<Outcome> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let last: Option<i64> = tx.query_row(
            "SELECT max(last_timestamp) FROM (
                SELECT last_timestamp FROM listings WHERE instance = ?1
                UNION ALL SELECT last_timestamp FROM removed WHERE instance = ?1)",
            [&listing.instance],
            |row| row.get(0),
        )?;
        if last.is_some_and(|last| timestamp <= last) {
            return Ok(Outcome::Replayed);
        }
        if blocked(&tx, &listing.instance, &listing.host())? {
            remove(&tx, &listing.instance, timestamp, now)?;
            tx.commit()?;
            return Ok(Outcome::Blocked);
        }
        // Another address has to prove itself again.
        tx.execute(
            "INSERT INTO listings
                (instance, public_key, last_timestamp, reported, body, address, tls, fingerprint, next_check)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?4)
             ON CONFLICT (instance) DO UPDATE SET
                last_timestamp = ?3, reported = ?4, body = ?5, address = ?6, tls = ?7, fingerprint = ?8,
                proven = iif(address = ?6 AND tls = ?7, proven, NULL),
                trusted = iif(address = ?6 AND tls = ?7, trusted, NULL),
                next_check = iif(address = ?6 AND tls = ?7, next_check, ?4),
                failures = iif(address = ?6 AND tls = ?7, failures, 0),
                problem = iif(address = ?6 AND tls = ?7, problem, NULL)",
            params![
                listing.instance,
                key.bytes(),
                timestamp,
                now,
                serde_json::to_string(listing)?,
                listing.address,
                listing.tls,
                listing.fingerprint(),
            ],
        )?;
        tx.execute(
            "DELETE FROM removed WHERE instance = ?1",
            [&listing.instance],
        )?;
        tx.commit()?;
        Ok(Outcome::Stored)
    }

    pub fn delete_listing(&self, instance: &str, timestamp: i64, now: i64) -> Result<Outcome> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let newer = tx.execute(
            "INSERT INTO removed
                SELECT ?1, ?2, ?3
                WHERE NOT EXISTS (SELECT 1 FROM listings WHERE instance = ?1 AND last_timestamp >= ?2)
             ON CONFLICT (instance) DO UPDATE SET last_timestamp = ?2, at = ?3 WHERE last_timestamp < ?2",
            params![instance, timestamp, now],
        )?;
        if newer == 0 {
            return Ok(Outcome::Replayed);
        }
        tx.execute("DELETE FROM listings WHERE instance = ?1", [instance])?;
        tx.commit()?;
        Ok(Outcome::Stored)
    }

    /// The listings to show, by name.
    pub fn visible(&self, review: bool, now: i64) -> Result<Vec<Entry>> {
        self.entries(
            "WHERE proven > ?1 AND reported > ?2 AND (NOT ?3 OR approved IS fingerprint)
             ORDER BY json_extract(body, '$.name') COLLATE NOCASE, instance",
            params![now - PROOF_LIFETIME, now - LISTING_LIFETIME, review],
        )
    }

    /// Every listing, the oldest report first.
    pub fn all(&self) -> Result<Vec<Entry>> {
        self.entries("ORDER BY reported, instance", [])
    }

    /// Listings whose address has to be checked now.
    pub fn due(&self, now: i64, most: usize) -> Result<Vec<Entry>> {
        self.entries(
            "WHERE next_check <= ?1 ORDER BY next_check LIMIT ?2",
            params![now, i64::try_from(most)?],
        )
    }

    fn entries(&self, tail: &str, params: impl rusqlite::Params) -> Result<Vec<Entry>> {
        let db = self.db();
        let mut statement = db.prepare_cached(&format!("SELECT {COLUMNS} FROM listings {tail}"))?;
        let rows = statement.query_map(params, entry)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Do not check a listing before `until`, if the address is still the same.
    pub fn postpone(&self, entry: &Entry, until: i64) -> Result<()> {
        let Listing { address, tls, .. } = &entry.listing;
        self.db().execute(
            "UPDATE listings SET next_check = ?4 WHERE instance = ?1 AND address = ?2 AND tls = ?3",
            params![entry.instance, address, tls, until],
        )?;
        Ok(())
    }

    /// Note the result of a check: whether the certificate was trusted, or
    /// what went wrong. It counts only if the address is still the same.
    pub fn checked(
        &self,
        checked: &Entry,
        result: &Result<Option<bool>, String>,
        now: i64,
    ) -> Result<()> {
        let db = self.db();
        let Listing { address, tls, .. } = &checked.listing;
        match result {
            Ok(trusted) => db.execute(
                "UPDATE listings SET proven = ?4, trusted = ?5, next_check = ?6, failures = 0, problem = NULL
                 WHERE instance = ?1 AND address = ?2 AND tls = ?3",
                params![checked.instance, address, tls, now, trusted, now + 12 * HOUR],
            )?,
            Err(problem) => {
                // After 1, 2, 4… minutes, and then every hour.
                let wait = (MINUTE << checked.failures.min(6)).min(HOUR);
                db.execute(
                    "UPDATE listings SET next_check = ?4, failures = failures + 1, problem = ?5
                     WHERE instance = ?1 AND address = ?2 AND tls = ?3",
                    params![checked.instance, address, tls, now + wait, problem],
                )?
            }
        };
        Ok(())
    }

    /// Approve a listing as it is now, if it is still what the caller saw.
    /// `None`: there is no such listing. The service may write meanwhile, so
    /// that one statement has to compare and approve.
    pub fn approve(&self, instance: &str, fingerprint: Option<&str>) -> Result<Option<bool>> {
        let db = self.db();
        let approved = db.execute(
            "UPDATE listings SET approved = fingerprint
             WHERE instance = ?1 AND (?2 IS NULL OR substr(fingerprint, 1, length(?2)) = ?2)",
            params![instance, fingerprint],
        )?;
        let exists = db
            .prepare_cached("SELECT 1 FROM listings WHERE instance = ?1")?
            .exists([instance])?;
        Ok((approved > 0 || exists).then_some(approved > 0))
    }

    /// Block an instance or a host with its subdomains, and delete what they
    /// listed. Returns how many listings that were.
    pub fn block(&self, what: &str, reason: &str, now: i64) -> Result<usize> {
        let what = what.trim_end_matches('.').to_ascii_lowercase();
        self.db().execute(
            "INSERT OR REPLACE INTO blocks VALUES (?1, ?2, ?3)",
            params![what, reason, now],
        )?;
        let mut deleted = 0;
        for entry in self.all()? {
            let mut db = self.db();
            let tx = db.transaction()?;
            if blocked(&tx, &entry.instance, &entry.listing.host())? {
                deleted += remove(&tx, &entry.instance, 0, now)?;
            }
            tx.commit()?;
        }
        Ok(deleted)
    }

    pub fn unblock(&self, what: &str) -> Result<bool> {
        let what = what.trim_end_matches('.').to_ascii_lowercase();
        Ok(self
            .db()
            .execute("DELETE FROM blocks WHERE what = ?1", [what])?
            > 0)
    }

    /// What is blocked, why and since when.
    pub fn blocks(&self) -> Result<Vec<(String, String, i64)>> {
        let db = self.db();
        let mut statement = db.prepare("SELECT what, reason, at FROM blocks ORDER BY at")?;
        let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The last heartbeat of every active instance.
    pub fn active(&self, now: i64) -> Result<Vec<Heartbeat>> {
        let db = self.db();
        let mut statement =
            db.prepare_cached("SELECT body FROM heartbeats WHERE last_seen > ?1")?;
        let rows = statement.query_map([now - ACTIVE], |r| r.get::<_, String>(0))?;
        rows.map(|body| Ok(serde_json::from_str(&body?)?)).collect()
    }

    /// The stored heartbeat of an instance as JSON, with the times of the first
    /// and the last one.
    pub fn stored_heartbeat(&self, instance: &str) -> Result<Option<(String, i64, i64)>> {
        Ok(self
            .db()
            .query_row(
                "SELECT body, first_seen, last_seen FROM heartbeats WHERE instance = ?1",
                [instance],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?)
    }

    /// Delete everything about an instance. Its next report starts anew.
    pub fn forget(&self, instance: &str) -> Result<bool> {
        let db = self.db();
        let mut deleted = 0;
        for table in ["listings", "heartbeats"] {
            let sql = format!("DELETE FROM {table} WHERE instance = ?1");
            deleted += db.execute(&sql, [instance])?;
        }
        Ok(deleted > 0)
    }

    /// Delete what is over. Returns how many listings and instances.
    pub fn expire(&self, now: i64) -> Result<(usize, usize)> {
        let db = self.db();
        let listings = db.execute(
            "DELETE FROM listings WHERE reported <= ?1",
            [now - LISTING_LIFETIME],
        )?;
        let instances = db.execute(
            "DELETE FROM heartbeats WHERE last_seen <= ?1",
            [now - HEARTBEAT_LIFETIME],
        )?;
        // A request can be older than its arrival by the skew, and newer.
        db.execute("DELETE FROM removed WHERE at <= ?1", [now - 3 * CLOCK_SKEW])?;
        Ok((listings, instances))
    }
}

/// Delete a listing. Neither its last request nor one from `timestamp` can be
/// replayed afterwards.
fn remove(tx: &Transaction<'_>, instance: &str, timestamp: i64, now: i64) -> Result<usize> {
    tx.execute(
        "INSERT OR REPLACE INTO removed
            SELECT instance, max(last_timestamp, ?2), ?3 FROM listings WHERE instance = ?1",
        params![instance, timestamp, now],
    )?;
    Ok(tx.execute("DELETE FROM listings WHERE instance = ?1", [instance])?)
}

fn blocked(db: &Connection, instance: &str, host: &str) -> Result<bool> {
    Ok(db
        .prepare_cached("SELECT 1 FROM blocks WHERE what IN (?1, ?2) OR ?2 LIKE '%.' || replace(what, '_', '\\_') ESCAPE '\\'")?
        .exists([instance, host])?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn key(n: u8) -> Key {
        Key::from_bytes(vec![n; 32])
    }

    fn listing(n: u8, address: &str) -> Listing {
        Listing {
            protocol: 1,
            instance: key(n).instance(),
            name: format!("Net {n}"),
            description: String::new(),
            address: address.to_owned(),
            tls: true,
            website: None,
            contact: None,
            tags: vec![],
        }
    }

    fn put(store: &Store, n: u8, address: &str, at: i64) -> Outcome {
        store
            .put_listing(&listing(n, address), &key(n), at, at)
            .unwrap()
    }

    fn prove(store: &Store, at: i64) {
        for entry in store.due(at, 10).unwrap() {
            store.checked(&entry, &Ok(Some(true)), at).unwrap();
        }
    }

    fn shown(store: &Store, review: bool, at: i64) -> usize {
        store.visible(review, at).unwrap().len()
    }

    #[test]
    fn a_listing_is_shown_while_it_is_proven_and_renewed() {
        let store = Store::in_memory().unwrap();
        assert_eq!(put(&store, 1, "a.example:1", NOW), Outcome::Stored);
        assert_eq!(shown(&store, false, NOW), 0);
        prove(&store, NOW);
        assert_eq!(
            (shown(&store, false, NOW), shown(&store, true, NOW)),
            (1, 0)
        );

        // The same again keeps the proof, another address does not.
        put(&store, 1, "a.example:1", NOW + 1);
        assert_eq!(shown(&store, false, NOW + 1), 1);
        put(&store, 1, "b.example:1", NOW + 2);
        assert_eq!(shown(&store, false, NOW + 2), 0);
        prove(&store, NOW + 2);
        assert_eq!(shown(&store, false, NOW + 2), 1);

        // A day without a proof hides it, a new one brings it back.
        assert!(store.due(NOW + 2 + 12 * HOUR - 1, 9).unwrap().is_empty());
        let later = NOW + 2 + DAY;
        assert_eq!(shown(&store, false, later), 0);
        prove(&store, later);
        assert_eq!(shown(&store, false, later), 1);

        // 8 days after the last report it is gone.
        let end = NOW + 2 + LISTING_LIFETIME;
        assert_eq!(store.expire(end - 1).unwrap(), (0, 0));
        prove(&store, end - 1);
        assert_eq!(
            (shown(&store, false, end - 1), shown(&store, false, end)),
            (1, 0)
        );
        assert_eq!(store.expire(end).unwrap(), (1, 0));
    }

    #[test]
    fn a_result_for_an_earlier_address_does_not_count() {
        let store = Store::in_memory().unwrap();
        put(&store, 1, "a.example:1", NOW);
        let earlier = store.due(NOW, 1).unwrap().remove(0);
        put(&store, 1, "victim.example:1", NOW + 1);
        store.checked(&earlier, &Ok(Some(true)), NOW + 2).unwrap();
        assert_eq!(shown(&store, false, NOW + 2), 0);
        store.postpone(&earlier, NOW + HOUR).unwrap();
        assert_eq!(store.due(NOW + 2, 1).unwrap().len(), 1);
        let current = store.due(NOW + 2, 1).unwrap().remove(0);
        store.postpone(&current, NOW + HOUR).unwrap();
        assert!(store.due(NOW + 2, 1).unwrap().is_empty());
    }

    #[test]
    fn failed_checks_are_repeated_less_and_less_often() {
        let store = Store::in_memory().unwrap();
        put(&store, 1, "a.example:1", NOW);
        let mut at = NOW;
        for wait in [1, 2, 4, 8, 16, 32, 60, 60] {
            let entry = store.due(at, 1).unwrap().remove(0);
            store.checked(&entry, &Err("no answer".into()), at).unwrap();
            at += wait * MINUTE;
            assert!(store.due(at - 1, 1).unwrap().is_empty(), "{wait}");
        }
        assert_eq!(
            store.all().unwrap()[0].problem.as_deref(),
            Some("no answer")
        );
    }

    #[test]
    fn nothing_is_taken_twice() {
        let store = Store::in_memory().unwrap();
        put(&store, 1, "a.example:1", NOW);
        assert_eq!(put(&store, 1, "a.example:1", NOW), Outcome::Replayed);
        let id = key(1).instance();
        assert_eq!(
            store.delete_listing(&id, NOW, NOW).unwrap(),
            Outcome::Replayed
        );
        assert_eq!(
            store.delete_listing(&id, NOW + 5, NOW).unwrap(),
            Outcome::Stored
        );
        assert!(store.all().unwrap().is_empty());
        // Neither the report before the removal nor the removal itself.
        assert_eq!(put(&store, 1, "a.example:1", NOW + 4), Outcome::Replayed);
        assert_eq!(
            store.delete_listing(&id, NOW + 5, NOW).unwrap(),
            Outcome::Replayed
        );
        store.expire(NOW + 2 * CLOCK_SKEW).unwrap();
        assert_eq!(put(&store, 1, "a.example:1", NOW + 4), Outcome::Replayed);
        assert_eq!(put(&store, 1, "a.example:1", NOW + 6), Outcome::Stored);
    }

    #[test]
    fn a_changed_listing_needs_another_review() {
        let store = Store::in_memory().unwrap();
        put(&store, 1, "a.example:1", NOW);
        prove(&store, NOW);
        let id = key(1).instance();
        assert_eq!(store.approve("nobody", None).unwrap(), None);
        assert_eq!(store.approve(&id, Some("0000")).unwrap(), Some(false));
        assert_eq!(store.approve(&id, None).unwrap(), Some(true));
        assert_eq!(shown(&store, true, NOW), 1);
        let mut changed = listing(1, "a.example:1");
        changed.description = "Buy now".into();
        store
            .put_listing(&changed, &key(1), NOW + 1, NOW + 1)
            .unwrap();
        assert_eq!(
            (shown(&store, true, NOW + 1), shown(&store, false, NOW + 1)),
            (0, 1)
        );
    }

    #[test]
    fn blocks_cover_instances_and_hosts_with_subdomains() {
        let store = Store::in_memory().unwrap();
        put(&store, 1, "irc.bad.example:1", NOW);
        put(&store, 2, "notbad.example:1", NOW);
        assert_eq!(store.block("Bad.example.", "spam", NOW).unwrap(), 1);
        assert_eq!(put(&store, 3, "bad.example:1", NOW), Outcome::Blocked);
        assert_eq!(store.block(&key(2).instance(), "spam", NOW).unwrap(), 1);
        assert_eq!(put(&store, 2, "other.example:1", NOW + 1), Outcome::Blocked);
        assert_eq!(store.blocks().unwrap().len(), 2);
        assert!(store.unblock("bad.example").unwrap());
        assert_eq!(put(&store, 3, "bad.example:1", NOW + 1), Outcome::Stored);
    }

    #[test]
    fn a_block_does_not_open_the_way_for_a_replay() {
        let store = Store::in_memory().unwrap();
        put(&store, 1, "a.example:1", NOW);
        store.block("bad.example", "spam", NOW).unwrap();
        // Deleted because the new address is blocked.
        assert_eq!(put(&store, 1, "bad.example:1", NOW + 1), Outcome::Blocked);
        assert_eq!(put(&store, 1, "a.example:1", NOW), Outcome::Replayed);
        assert_eq!(put(&store, 1, "a.example:1", NOW + 2), Outcome::Stored);
        // Deleted by the block.
        assert_eq!(store.block("a.example", "spam", NOW + 2).unwrap(), 1);
        store.unblock("a.example").unwrap();
        assert_eq!(put(&store, 1, "a.example:1", NOW + 2), Outcome::Replayed);
        assert_eq!(put(&store, 1, "a.example:1", NOW + 3), Outcome::Stored);
    }

    #[test]
    fn heartbeats_become_inactive_and_are_deleted() {
        let store = Store::in_memory().unwrap();
        let mut beat = Heartbeat {
            protocol: 1,
            instance: key(1).instance(),
            version: "1.15.0".into(),
            plugin_abi: 4,
            os: "linux".into(),
            uptime: "<1d".into(),
            users: "0".into(),
            channels: "0".into(),
            features: vec![],
        };
        assert_eq!(store.heartbeat(&beat, NOW, NOW).unwrap(), Outcome::Stored);
        assert_eq!(store.heartbeat(&beat, NOW, NOW).unwrap(), Outcome::Replayed);
        beat.version = "1.16.0".into();
        store.heartbeat(&beat, NOW + 1, NOW + 1).unwrap();
        let (body, first, last) = store.stored_heartbeat(&beat.instance).unwrap().unwrap();
        assert!(
            body.contains("1.16.0") && (first, last) == (NOW, NOW + 1),
            "{body}"
        );
        let active = store.active(NOW + ACTIVE).unwrap();
        assert_eq!((active.len(), active[0].version.as_str()), (1, "1.16.0"));
        assert!(store.active(NOW + 1 + ACTIVE).unwrap().is_empty());
        assert_eq!(store.expire(NOW + HEARTBEAT_LIFETIME).unwrap(), (0, 0));
        assert_eq!(store.expire(NOW + 1 + HEARTBEAT_LIFETIME).unwrap(), (0, 1));

        store.heartbeat(&beat, NOW, NOW).unwrap();
        assert!(store.forget(&beat.instance).unwrap());
        assert!(!store.forget(&beat.instance).unwrap());
    }
}
