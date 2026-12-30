//! Synchronous SQLite abstraction implemented over Cloudflare Durable Object `SqlStorage`
//! on `wasm32` and over in-memory `rusqlite` in native unit tests.

use anyhow::{Context, Result, bail};

#[derive(Debug, Clone, PartialEq)]
pub enum SqlVal {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    Blob(Vec<u8>),
}

impl From<i64> for SqlVal {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<bool> for SqlVal {
    fn from(v: bool) -> Self {
        Self::Int(i64::from(v))
    }
}

impl From<String> for SqlVal {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}

impl From<&str> for SqlVal {
    fn from(v: &str) -> Self {
        Self::Text(v.to_owned())
    }
}

impl From<Vec<u8>> for SqlVal {
    fn from(v: Vec<u8>) -> Self {
        Self::Blob(v)
    }
}

impl From<&[u8]> for SqlVal {
    fn from(v: &[u8]) -> Self {
        Self::Blob(v.to_vec())
    }
}

impl<T: Into<SqlVal>> From<Option<T>> for SqlVal {
    fn from(v: Option<T>) -> Self {
        match v {
            Some(inner) => inner.into(),
            None => Self::Null,
        }
    }
}

impl SqlVal {
    pub fn as_i64(&self) -> Result<i64> {
        match self {
            Self::Int(v) => Ok(*v),
            Self::Bool(b) => Ok(i64::from(*b)),
            other => bail!("expected integer column, got {other:?}"),
        }
    }

    pub fn as_opt_i64(&self) -> Result<Option<i64>> {
        match self {
            Self::Null => Ok(None),
            other => Ok(Some(other.as_i64()?)),
        }
    }

    pub fn as_bool(&self) -> Result<bool> {
        match self {
            Self::Bool(b) => Ok(*b),
            Self::Int(v) => Ok(*v != 0),
            other => bail!("expected boolean/integer column, got {other:?}"),
        }
    }

    pub fn as_str(&self) -> Result<&str> {
        match self {
            Self::Text(s) => Ok(s.as_str()),
            other => bail!("expected text column, got {other:?}"),
        }
    }

    pub fn as_opt_str(&self) -> Result<Option<&str>> {
        match self {
            Self::Null => Ok(None),
            Self::Text(s) => Ok(Some(s.as_str())),
            other => bail!("expected nullable text column, got {other:?}"),
        }
    }

    pub fn as_blob(&self) -> Result<&[u8]> {
        match self {
            Self::Blob(b) => Ok(b.as_slice()),
            other => bail!("expected blob column, got {other:?}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SqlRow(pub Vec<SqlVal>);

impl SqlRow {
    pub fn col(&self, idx: usize) -> Result<&SqlVal> {
        self.0
            .get(idx)
            .with_context(|| format!("missing SQL column at index {idx}"))
    }
}

#[derive(Debug, Clone)]
pub struct SqlResult {
    pub rows: Vec<SqlRow>,
    pub rows_written: usize,
}

impl SqlResult {
    pub fn single(self) -> Result<SqlRow> {
        self.rows
            .into_iter()
            .next()
            .context("expected at least one SQL row")
    }

    pub fn optional(self) -> Option<SqlRow> {
        self.rows.into_iter().next()
    }
}

/// Minimal synchronous SQLite driver contract shared by Durable Object `SqlStorage` and tests.
pub trait SqlDb {
    fn exec(&self, sql: &str, params: &[SqlVal]) -> Result<SqlResult>;
    fn transaction<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce() -> Result<T>;
}

#[cfg(target_arch = "wasm32")]
pub struct DoSqlDb {
    storage: worker::Storage,
    sql: worker::SqlStorage,
}

#[cfg(target_arch = "wasm32")]
impl DoSqlDb {
    pub fn new(state: &worker::State) -> Self {
        let storage = state.storage();
        let sql = storage.sql();
        Self { storage, sql }
    }
}

#[cfg(target_arch = "wasm32")]
fn to_do_val(val: &SqlVal) -> worker::SqlStorageValue {
    match val {
        SqlVal::Null => worker::SqlStorageValue::Null,
        SqlVal::Bool(b) => worker::SqlStorageValue::Integer(i64::from(*b)),
        SqlVal::Int(i) => worker::SqlStorageValue::Integer(*i),
        SqlVal::Text(s) => worker::SqlStorageValue::String(s.clone()),
        SqlVal::Blob(b) => worker::SqlStorageValue::Blob(b.clone()),
    }
}

#[cfg(target_arch = "wasm32")]
fn from_do_val(val: worker::SqlStorageValue) -> Result<SqlVal> {
    match val {
        worker::SqlStorageValue::Null => Ok(SqlVal::Null),
        worker::SqlStorageValue::Boolean(b) => Ok(SqlVal::Bool(b)),
        worker::SqlStorageValue::Integer(i) => Ok(SqlVal::Int(i)),
        worker::SqlStorageValue::Float(f) => Ok(SqlVal::Int(f as i64)),
        worker::SqlStorageValue::String(s) => Ok(SqlVal::Text(s)),
        worker::SqlStorageValue::Blob(b) => Ok(SqlVal::Blob(b)),
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn resolve_transaction_outcome<T, E: std::fmt::Display>(
    result: Option<Result<T>>,
    tx_res: std::result::Result<(), E>,
) -> Result<T> {
    match (result, tx_res) {
        (Some(Ok(val)), Ok(())) => Ok(val),
        (Some(Ok(_)), Err(err)) => Err(anyhow::anyhow!(
            "durable object transaction commit failed: {err}"
        )),
        (Some(Err(app_err)), _) => Err(app_err),
        (None, Err(err)) => Err(anyhow::anyhow!("durable object transaction failed: {err}")),
        (None, Ok(())) => Err(anyhow::anyhow!(
            "durable object transaction produced no result"
        )),
    }
}

#[cfg(target_arch = "wasm32")]
impl SqlDb for DoSqlDb {
    fn exec(&self, sql: &str, params: &[SqlVal]) -> Result<SqlResult> {
        let bindings = if params.is_empty() {
            None
        } else {
            Some(params.iter().map(to_do_val).collect())
        };
        let cursor = self
            .sql
            .exec(sql, bindings)
            .map_err(|e| anyhow::anyhow!("DO SQLite error: {e}"))?;
        let mut rows = Vec::new();
        for raw_row in cursor.raw() {
            let vals = raw_row.map_err(|e| anyhow::anyhow!("DO SQLite row error: {e}"))?;
            let mut converted = Vec::with_capacity(vals.len());
            for v in vals {
                converted.push(from_do_val(v)?);
            }
            rows.push(SqlRow(converted));
        }
        let rows_written = cursor.rows_written();
        Ok(SqlResult { rows, rows_written })
    }

    fn transaction<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce() -> Result<T>,
    {
        let mut result: Option<Result<T>> = None;
        let tx_res = self.storage.transaction_sync(|| {
            let out = f();
            let is_ok = out.is_ok();
            result = Some(out);
            if is_ok {
                Ok(())
            } else {
                Err(worker::Error::RustError("rollback".into()))
            }
        });
        resolve_transaction_outcome(result, tx_res)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub struct SqliteTestDb {
    conn: std::cell::RefCell<rusqlite::Connection>,
    depth: std::cell::Cell<usize>,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl SqliteTestDb {
    pub fn in_memory() -> Result<Self> {
        let conn = rusqlite::Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", true)?;
        Ok(Self {
            conn: std::cell::RefCell::new(conn),
            depth: std::cell::Cell::new(0),
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
fn to_rusqlite_val(v: &SqlVal) -> rusqlite::types::Value {
    match v {
        SqlVal::Null => rusqlite::types::Value::Null,
        SqlVal::Bool(b) => rusqlite::types::Value::Integer(i64::from(*b)),
        SqlVal::Int(i) => rusqlite::types::Value::Integer(*i),
        SqlVal::Text(s) => rusqlite::types::Value::Text(s.clone()),
        SqlVal::Blob(b) => rusqlite::types::Value::Blob(b.clone()),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
fn from_rusqlite_val(v: rusqlite::types::ValueRef<'_>) -> Result<SqlVal> {
    Ok(match v {
        rusqlite::types::ValueRef::Null => SqlVal::Null,
        rusqlite::types::ValueRef::Integer(i) => SqlVal::Int(i),
        rusqlite::types::ValueRef::Real(f) => SqlVal::Int(f as i64),
        rusqlite::types::ValueRef::Text(t) => SqlVal::Text(std::str::from_utf8(t)?.to_owned()),
        rusqlite::types::ValueRef::Blob(b) => SqlVal::Blob(b.to_vec()),
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl SqlDb for SqliteTestDb {
    fn exec(&self, sql: &str, params: &[SqlVal]) -> Result<SqlResult> {
        let conn = self.conn.borrow();
        let mut stmt = conn.prepare(sql)?;
        let col_count = stmt.column_count();
        let bound: Vec<rusqlite::types::Value> = params.iter().map(to_rusqlite_val).collect();
        let before = conn.total_changes();
        if col_count == 0 {
            let written = stmt.execute(rusqlite::params_from_iter(bound))?;
            return Ok(SqlResult {
                rows: Vec::new(),
                rows_written: written,
            });
        }
        let mut rows = Vec::new();
        let mut mapped = stmt.query(rusqlite::params_from_iter(bound))?;
        while let Some(row) = mapped.next()? {
            let mut cols = Vec::with_capacity(col_count);
            for i in 0..col_count {
                cols.push(from_rusqlite_val(row.get_ref(i)?)?);
            }
            rows.push(SqlRow(cols));
        }
        let after = conn.total_changes();
        Ok(SqlResult {
            rows,
            rows_written: (after.saturating_sub(before)) as usize,
        })
    }

    fn transaction<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce() -> Result<T>,
    {
        let level = self.depth.get() + 1;
        self.depth.set(level);
        let sp = format!("sp_{level}");
        self.conn
            .borrow()
            .execute_batch(&format!("SAVEPOINT {sp}"))?;
        let out = f();
        if out.is_err() {
            let _ = self
                .conn
                .borrow()
                .execute_batch(&format!("ROLLBACK TO {sp}"));
        }
        let _ = self.conn.borrow().execute_batch(&format!("RELEASE {sp}"));
        self.depth.set(level - 1);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_transaction_outcome;
    use anyhow::anyhow;

    #[test]
    fn resolve_transaction_outcome_propagates_commit_failure_and_preserves_app_error() {
        assert_eq!(
            resolve_transaction_outcome::<i64, &str>(Some(Ok(42)), Ok(())).unwrap(),
            42
        );

        let commit_err = resolve_transaction_outcome(Some(Ok(42)), Err("disk full"))
            .expect_err("commit failure must not be swallowed as Ok(42)");
        assert!(
            commit_err
                .to_string()
                .contains("durable object transaction commit failed: disk full"),
            "unexpected error: {commit_err}"
        );

        let app_err = resolve_transaction_outcome::<i64, &str>(
            Some(Err(anyhow!("app denied"))),
            Err("rollback"),
        )
        .expect_err("app error must be returned");
        assert_eq!(app_err.to_string(), "app denied");

        let tx_err = resolve_transaction_outcome::<i64, &str>(None, Err("storage crashed"))
            .expect_err("missing result with storage error must fail");
        assert!(
            tx_err
                .to_string()
                .contains("durable object transaction failed: storage crashed"),
            "unexpected error: {tx_err}"
        );

        let empty_err = resolve_transaction_outcome::<i64, &str>(None, Ok(()))
            .expect_err("missing result must fail");
        assert!(
            empty_err
                .to_string()
                .contains("durable object transaction produced no result"),
            "unexpected error: {empty_err}"
        );
    }
}
