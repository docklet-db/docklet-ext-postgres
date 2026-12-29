//! PostgreSQL driver for Docklet, backed by pure-Rust `tokio-postgres` + `rustls`.

mod decode;
mod sql;
pub mod tls;

use std::collections::{HashMap, HashSet};
use std::error::Error as StdError;
use std::future::Future;
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use docklet_driver_api::{
    ColumnInfo, ConnectionConfig, ConnectionId, ConnectionSummary, ConstraintInfo, ConstraintKind,
    DatabaseDriver, DatabaseError, DatabaseKind, ExportedDdl, ForeignKeyTarget, IndexInfo,
    ObjectKind, QueryColumn, QueryId, QueryRequest, QueryResult, QueryRow, ReferencingKey,
    SchemaInfo, SchemaObject, Secret, SslMode, TableDescription, TableDetails, TableInfo,
    TableStats, TriggerInfo,
};
use futures_util::TryStreamExt;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::task::AbortHandle;
use tokio_postgres::types::{FromSql, ToSql, Type};
use tokio_postgres::{CancelToken, Client, Config, NoTls, Row, SimpleQueryMessage};

pub use decode::{decode_pg_binary, decode_pg_bytea, decode_pg_text, is_known_binary_type};
pub use sql::{
    decode_pg_trigger_type, format_pg_column_ddl, format_pg_column_default, format_pg_sequence_ddl,
    format_pg_server_version, is_empty_sql, is_plsql_block, is_read_sql, parse_pg_index_col,
    quote_ident, strip_check_condition, strip_terminator, transaction_control,
};

use decode::PgCell;
use sql::uses_extended_query;
use tls::build_rustls_connector;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn col<'a, T: FromSql<'a>>(row: &'a Row, idx: usize) -> Result<T, DatabaseError> {
    row.try_get(idx).map_err(query_error)
}

/// Formats an error and its full `source()` chain without losing inner causes
/// (`tokio_postgres::Error::to_string()` omits the underlying `cause`).
pub fn format_error_chain(err: &(dyn StdError + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        let text = e.to_string();
        let trimmed = text.trim();
        if !trimmed.is_empty() && parts.last().map(String::as_str) != Some(trimmed) {
            parts.push(trimmed.to_owned());
        }
        cur = e.source();
    }
    if parts.is_empty() {
        "unknown error".into()
    } else {
        parts.join(": ")
    }
}

/// Returns `true` when an error chain indicates an authentication failure
/// (missing password, wrong password, SASL/SCRAM auth rejection, etc.).
pub fn is_auth_error_text(chain: &str) -> bool {
    let lc = chain.to_ascii_lowercase();
    lc.contains("password authentication failed")
        || lc.contains("password missing")
        || lc.contains("no password")
        || lc.contains("authentication error")
}

fn format_db_error(db: &tokio_postgres::error::DbError) -> String {
    let mut out = db.message().to_owned();
    if let Some(detail) = db.detail().filter(|d| !d.trim().is_empty()) {
        out.push_str("\nDETAIL: ");
        out.push_str(detail);
    }
    if let Some(hint) = db.hint().filter(|h| !h.trim().is_empty()) {
        out.push_str("\nHINT: ");
        out.push_str(hint);
    }
    if let Some(where_) = db.where_().filter(|w| !w.trim().is_empty()) {
        out.push_str("\nWHERE: ");
        out.push_str(where_);
    }
    if let Some(pos) = db.position() {
        match pos {
            tokio_postgres::error::ErrorPosition::Original(p) => {
                out.push_str(&format!("\nPOSITION: {p}"));
            }
            tokio_postgres::error::ErrorPosition::Internal { position, query } => {
                out.push_str(&format!("\nINTERNAL POSITION: {position} ({query})"));
            }
        }
    }
    out
}

/// Returns `true` when a `Prefer`-mode connect failure was caused by `SSLRequest` EOF/reset
/// or TLS negotiation failure (and NOT an authentication, database, or TCP connect error).
pub fn should_retry_plaintext_in_prefer(err: &tokio_postgres::Error) -> bool {
    if err.as_db_error().is_some() {
        return false;
    }
    let chain = format_error_chain(err);
    if is_auth_error_text(&chain) {
        return false;
    }
    let top = err.to_string();
    if top == "error performing TLS handshake" || err.is_closed() {
        return true;
    }
    if top == "error communicating with the server" {
        let mut cur: Option<&(dyn StdError + 'static)> = err.source();
        while let Some(e) = cur {
            if let Some(io_err) = e.downcast_ref::<io::Error>()
                && matches!(
                    io_err.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                )
            {
                return true;
            }
            cur = e.source();
        }
    }
    false
}

fn connect_error(err: tokio_postgres::Error) -> DatabaseError {
    if err
        .as_db_error()
        .is_some_and(|db| matches!(db.code().code(), "28P01" | "28000"))
    {
        return DatabaseError::AuthenticationFailed;
    }
    let chain = format_error_chain(&err);
    if is_auth_error_text(&chain) {
        return DatabaseError::AuthenticationFailed;
    }
    let message = match err.as_db_error() {
        Some(db) => format!("{} (SQLSTATE {})", format_db_error(db), db.code().code()),
        None => chain,
    };
    DatabaseError::ConnectionFailed { message }
}

fn query_error_with_context(
    err: tokio_postgres::Error,
    server: Option<&str>,
    op: Option<&str>,
) -> DatabaseError {
    let sql_state = err.as_db_error().map(|db| db.code().code().to_owned());
    let mut message = err
        .as_db_error()
        .map(format_db_error)
        .unwrap_or_else(|| format_error_chain(&err));
    let mut ctx_parts: Vec<String> = Vec::new();
    if let Some(srv) = server.filter(|s| !s.trim().is_empty()) {
        ctx_parts.push(format!("server: {srv}"));
    }
    if let Some(code) = sql_state.as_deref() {
        ctx_parts.push(format!("SQLSTATE: {code}"));
    }
    if let Some(op_name) = op.filter(|s| !s.trim().is_empty()) {
        ctx_parts.push(format!("op: {op_name}"));
    }
    if !ctx_parts.is_empty() {
        message.push_str(&format!("\n[{}]", ctx_parts.join(" | ")));
    }
    DatabaseError::Query { message, sql_state }
}

fn query_error(err: tokio_postgres::Error) -> DatabaseError {
    query_error_with_context(err, None, None)
}

fn map_cancel_or_query(
    err: tokio_postgres::Error,
    qid: &QueryId,
    server: Option<&str>,
) -> DatabaseError {
    if err.as_db_error().is_some_and(|db| db.code().code() == "57014") {
        DatabaseError::Cancelled { query: qid.clone() }
    } else {
        query_error_with_context(err, server, None)
    }
}

fn is_sqlstate(err: &tokio_postgres::Error, code: &str) -> bool {
    err.as_db_error().is_some_and(|db| db.code().code() == code)
}

/// True when a catalog/metadata query failed because the server is a PG-compatible derivative
/// (e.g. PolarDB-O, openGauss, KingbaseES, CockroachDB, Greenplum) or restricted role lacking
/// an optional PostgreSQL system view, column, or function.
fn is_compat_degradable_error(err: &tokio_postgres::Error) -> bool {
    err.as_db_error().is_some_and(|db| {
        matches!(
            db.code().code(),
            "0A000" | "42501" | "42601" | "42703" | "42883" | "42P01"
        )
    })
}

async fn query_optional_rows(
    client: &Client,
    sql: &str,
    params: &[(&(dyn ToSql + Sync), Type)],
    in_tx: bool,
    server: Option<&str>,
    op: &str,
) -> Result<Option<Vec<Row>>, DatabaseError> {
    if in_tx {
        client
            .batch_execute("SAVEPOINT _docklet_opt")
            .await
            .map_err(|e| query_error_with_context(e, server, Some(op)))?;
    }
    match client.query_typed(sql, params).await {
        Ok(rows) => {
            if in_tx {
                let _ = client.batch_execute("RELEASE SAVEPOINT _docklet_opt").await;
            }
            Ok(Some(rows))
        }
        Err(err) if is_compat_degradable_error(&err) => {
            if in_tx {
                let _ = client
                    .batch_execute("ROLLBACK TO SAVEPOINT _docklet_opt; RELEASE SAVEPOINT _docklet_opt")
                    .await;
            }
            Ok(None)
        }
        Err(err) => {
            if in_tx {
                let _ = client
                    .batch_execute("ROLLBACK TO SAVEPOINT _docklet_opt; RELEASE SAVEPOINT _docklet_opt")
                    .await;
            }
            Err(query_error_with_context(err, server, Some(op)))
        }
    }
}

fn delete_action(code: i8) -> &'static str {
    match code as u8 as char {
        'c' => "CASCADE",
        'n' => "SET NULL",
        'd' => "SET DEFAULT",
        'r' => "RESTRICT",
        _ => "NO ACTION",
    }
}

struct Session {
    client: AsyncMutex<Client>,
    cancel_token: CancelToken,
    effective_ssl_mode: SslMode,
    server_version: Option<String>,
    conn_abort: AbortHandle,
    auto_commit: AtomicBool,
    in_tx: AtomicBool,
    active: Mutex<(Option<QueryId>, HashSet<QueryId>)>,
}

/// Best-effort server identity probe using unnamed extended queries (zero named prepared
/// statements, safe for PgBouncer/PolarProxy). Captures the real product banner (`SELECT version()`)
/// and any compatibility mode (`polar_comp_oracle_mode`, `polar_version`, `sql_compatibility`,
/// `database_mode`, `ora_compatible`) without ever failing the connection if unsupported.
async fn probe_server_version(client: &Client, param_version: Option<&str>) -> Option<String> {
    let mut banner: Option<String> = None;
    if let Ok(Some(row)) = client.query_typed_opt("SELECT version()", &[]).await
        && let Ok(Some(val)) = row.try_get::<_, Option<String>>(0)
    {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            banner = Some(trimmed.to_owned());
        }
    }

    let mut compat_settings: Vec<(String, String)> = Vec::new();
    if banner.is_some() {
        const COMPAT_SQL: &str = "SELECT name, setting FROM pg_settings \
            WHERE name IN ('polar_comp_oracle_mode', 'polar_version', 'sql_compatibility', 'database_mode', 'ora_compatible')";
        if let Ok(rows) = client.query_typed(COMPAT_SQL, &[]).await {
            for row in rows {
                if let (Ok(k), Ok(v)) = (row.try_get::<_, String>(0), row.try_get::<_, String>(1)) {
                    compat_settings.push((k, v));
                }
            }
        }
    }

    format_pg_server_version(param_version, banner.as_deref(), &compat_settings)
}

impl Session {
    async fn open(
        host: &str,
        port: u16,
        db: &str,
        user: &str,
        pass: Option<&str>,
        ssl_mode: SslMode,
    ) -> Result<Self, DatabaseError> {
        if host.trim().is_empty() {
            return Err(DatabaseError::InvalidConfig { message: "host is required".into() });
        }
        if port == 0 {
            return Err(DatabaseError::InvalidConfig { message: "port is required".into() });
        }
        if user.trim().is_empty() {
            return Err(DatabaseError::InvalidConfig { message: "user is required".into() });
        }
        let mut cfg = Config::new();
        cfg.host(host.trim())
            .port(port)
            .user(user.trim())
            .dbname(if db.trim().is_empty() { "postgres" } else { db.trim() })
            .application_name("Docklet")
            .connect_timeout(Duration::from_secs(15));
        if let Some(pw) = pass {
            cfg.password(pw);
        }

        let (client, param_version, conn_abort, effective_ssl_mode) = match ssl_mode {
            SslMode::Disable => {
                cfg.ssl_mode(tokio_postgres::config::SslMode::Disable);
                let (client, conn) = cfg.connect(NoTls).await.map_err(connect_error)?;
                let ver = conn.parameter("server_version").map(str::to_owned);
                let abort = tokio::spawn(async move {
                    let _ = conn.await;
                })
                .abort_handle();
                (client, ver, abort, SslMode::Disable)
            }
            SslMode::Require => {
                cfg.ssl_mode(tokio_postgres::config::SslMode::Require);
                let tls = build_rustls_connector()?;
                let (client, conn) = cfg.connect(tls).await.map_err(connect_error)?;
                let ver = conn.parameter("server_version").map(str::to_owned);
                let abort = tokio::spawn(async move {
                    let _ = conn.await;
                })
                .abort_handle();
                (client, ver, abort, SslMode::Require)
            }
            SslMode::Prefer => {
                cfg.ssl_mode(tokio_postgres::config::SslMode::Prefer);
                let tls = build_rustls_connector()?;
                match cfg.connect(tls).await {
                    Ok((client, conn)) => {
                        let ver = conn.parameter("server_version").map(str::to_owned);
                        let abort = tokio::spawn(async move {
                            let _ = conn.await;
                        })
                        .abort_handle();
                        (client, ver, abort, SslMode::Prefer)
                    }
                    Err(err) if should_retry_plaintext_in_prefer(&err) => {
                        cfg.ssl_mode(tokio_postgres::config::SslMode::Disable);
                        let (client, conn) = cfg.connect(NoTls).await.map_err(connect_error)?;
                        let ver = conn.parameter("server_version").map(str::to_owned);
                        let abort = tokio::spawn(async move {
                            let _ = conn.await;
                        })
                        .abort_handle();
                        (client, ver, abort, SslMode::Disable)
                    }
                    Err(err) => return Err(connect_error(err)),
                }
            }
        };

        let server_version = probe_server_version(&client, param_version.as_deref()).await;
        let cancel_token = client.cancel_token();
        Ok(Self {
            client: AsyncMutex::new(client),
            cancel_token,
            effective_ssl_mode,
            server_version,
            conn_abort,
            auto_commit: AtomicBool::new(true),
            in_tx: AtomicBool::new(false),
            active: Mutex::new((None, HashSet::new())),
        })
    }

    fn server_label(&self) -> Option<&str> {
        self.server_version.as_deref()
    }

    async fn cancel_query_remote(&self) -> Result<(), DatabaseError> {
        match self.effective_ssl_mode {
            SslMode::Disable => self.cancel_token.cancel_query(NoTls).await.map_err(query_error),
            SslMode::Prefer | SslMode::Require => {
                let tls = build_rustls_connector()?;
                self.cancel_token.cancel_query(tls).await.map_err(query_error)
            }
        }
    }

    async fn begin_if_needed(&self, client: &Client) -> Result<(), DatabaseError> {
        if !self.auto_commit.load(Ordering::SeqCst) && !self.in_tx.load(Ordering::SeqCst) {
            client
                .batch_execute("BEGIN")
                .await
                .map_err(|e| query_error_with_context(e, self.server_label(), Some("begin_tx")))?;
            self.in_tx.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    async fn end_tx(&self, client: &Client, commit: bool) -> Result<(), DatabaseError> {
        if !self.in_tx.load(Ordering::SeqCst) {
            return Ok(());
        }
        let op = if commit { "commit" } else { "rollback" };
        let res = client
            .batch_execute(if commit { "COMMIT" } else { "ROLLBACK" })
            .await
            .map_err(|e| query_error_with_context(e, self.server_label(), Some(op)));
        // Always clear `in_tx`: in PostgreSQL even a failed COMMIT (e.g. deferred constraint
        // violation) rolls back and ends the transaction block.
        self.in_tx.store(false, Ordering::SeqCst);
        res
    }
}

type RunningMap = Arc<Mutex<HashMap<(ConnectionId, QueryId), Arc<Session>>>>;

pub struct PostgresDriver {
    rt: Option<Runtime>,
    sessions: Mutex<HashMap<ConnectionId, Arc<Session>>>,
    running: RunningMap,
    next: AtomicU64,
}

impl Default for PostgresDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PostgresDriver {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

impl PostgresDriver {
    pub fn new() -> Self {
        let rt = Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("docklet-pg")
            .enable_all()
            .build()
            .expect("failed to initialize tokio runtime for PostgresDriver");
        Self {
            rt: Some(rt),
            sessions: Mutex::default(),
            running: Arc::new(Mutex::default()),
            next: AtomicU64::new(1),
        }
    }

    fn session(&self, id: &ConnectionId) -> Result<Arc<Session>, DatabaseError> {
        lock(&self.sessions)
            .get(id)
            .cloned()
            .ok_or_else(|| DatabaseError::UnknownConnection { connection: id.clone() })
    }

    /// Dispatches an async task onto the driver's dedicated Tokio runtime and awaits the result
    /// via a runtime-agnostic `oneshot::Receiver`, safe both inside and outside a Tokio context.
    async fn run_on_rt<F, T>(&self, fut: F) -> Result<T, DatabaseError>
    where
        F: Future<Output = Result<T, DatabaseError>> + Send + 'static,
        T: Send + 'static,
    {
        let rt = self.rt.as_ref().ok_or_else(|| DatabaseError::Internal {
            message: "postgres runtime shut down".into(),
        })?;
        let (tx, rx) = oneshot::channel();
        rt.spawn(async move {
            let _ = tx.send(fut.await);
        });
        rx.await.unwrap_or_else(|_| {
            Err(DatabaseError::Internal { message: "postgres worker task cancelled".into() })
        })
    }
}

async fn open_pg(config: ConnectionConfig, secret: Option<Secret>) -> Result<Session, DatabaseError> {
    match config {
        ConnectionConfig::Postgres { host, port, database, user, ssl_mode } => {
            Session::open(
                &host,
                port,
                &database,
                &user,
                secret.as_ref().map(Secret::expose),
                ssl_mode.unwrap_or_default(),
            )
            .await
        }
        other => Err(DatabaseError::InvalidConfig {
            message: format!("expected a Postgres config, got {:?}", other.kind()),
        }),
    }
}

struct ColumnMeta {
    info: ColumnInfo,
    identity: String,
    generated: String,
    expr: Option<String>,
}

async fn lookup_relation(
    client: &Client,
    schema: &str,
    name: &str,
    relkinds_sql: &str,
    server: Option<&str>,
    op: &str,
) -> Result<Option<(u32, String)>, DatabaseError> {
    let sql = format!(
        "SELECT c.oid, c.relkind::text \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ({relkinds_sql})"
    );
    let Some(row) = client
        .query_typed_opt(&sql, &[(&schema, Type::TEXT), (&name, Type::TEXT)])
        .await
        .map_err(|e| query_error_with_context(e, server, Some(op)))?
    else {
        return Ok(None);
    };
    Ok(Some((col(&row, 0)?, col(&row, 1)?)))
}

async fn query_columns_with_fallback(
    client: &Client,
    oid: u32,
    in_tx: bool,
    server: Option<&str>,
    op: &str,
) -> Result<Vec<Row>, DatabaseError> {
    const SQL_PG12: &str = "SELECT a.attname, format_type(a.atttypid, a.atttypmod), NOT a.attnotnull, \
        pg_get_expr(d.adbin, d.adrelid), col_description(a.attrelid, a.attnum), \
        EXISTS (SELECT 1 FROM pg_constraint con WHERE con.conrelid = a.attrelid AND con.contype = 'p' AND a.attnum = ANY(con.conkey)), \
        COALESCE(a.attidentity::text, ''), COALESCE(a.attgenerated::text, '') \
        FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
        WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum";
    const SQL_PG10: &str = "SELECT a.attname, format_type(a.atttypid, a.atttypmod), NOT a.attnotnull, \
        pg_get_expr(d.adbin, d.adrelid), col_description(a.attrelid, a.attnum), \
        EXISTS (SELECT 1 FROM pg_constraint con WHERE con.conrelid = a.attrelid AND con.contype = 'p' AND a.attnum = ANY(con.conkey)), \
        COALESCE(a.attidentity::text, ''), ''::text \
        FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
        WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum";
    const SQL_LEGACY: &str = "SELECT a.attname, format_type(a.atttypid, a.atttypmod), NOT a.attnotnull, \
        pg_get_expr(d.adbin, d.adrelid), col_description(a.attrelid, a.attnum), \
        EXISTS (SELECT 1 FROM pg_constraint con WHERE con.conrelid = a.attrelid AND con.contype = 'p' AND a.attnum = ANY(con.conkey)), \
        ''::text, ''::text \
        FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
        WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum";

    let candidates = [SQL_PG12, SQL_PG10, SQL_LEGACY];
    for (idx, sql) in candidates.iter().enumerate() {
        let has_next = idx + 1 < candidates.len();
        if in_tx && has_next {
            client
                .batch_execute("SAVEPOINT _docklet_colmeta")
                .await
                .map_err(|e| query_error_with_context(e, server, Some(op)))?;
        }
        match client.query_typed(sql, &[(&oid, Type::OID)]).await {
            Ok(rows) => {
                if in_tx && has_next {
                    let _ = client.batch_execute("RELEASE SAVEPOINT _docklet_colmeta").await;
                }
                return Ok(rows);
            }
            Err(err) if has_next && is_sqlstate(&err, "42703") => {
                if in_tx {
                    let _ = client
                        .batch_execute("ROLLBACK TO SAVEPOINT _docklet_colmeta; RELEASE SAVEPOINT _docklet_colmeta")
                        .await;
                }
                continue;
            }
            Err(err) => {
                if in_tx && has_next {
                    let _ = client
                        .batch_execute("ROLLBACK TO SAVEPOINT _docklet_colmeta; RELEASE SAVEPOINT _docklet_colmeta")
                        .await;
                }
                return Err(query_error_with_context(err, server, Some(op)));
            }
        }
    }
    unreachable!()
}

async fn read_columns_meta_by_oid(
    client: &Client,
    oid: u32,
    in_tx: bool,
    server: Option<&str>,
    op: &str,
) -> Result<Vec<ColumnMeta>, DatabaseError> {
    let rows = query_columns_with_fallback(client, oid, in_tx, server, op).await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let name: String = col(&r, 0)?;
        let data_type: String = col(&r, 1)?;
        let nullable: bool = col(&r, 2)?;
        let expr: Option<String> = col(&r, 3)?;
        let comment: Option<String> = col(&r, 4)?;
        let primary_key: bool = col(&r, 5)?;
        let identity: String = col::<Option<String>>(&r, 6)?.unwrap_or_default();
        let generated: String = col::<Option<String>>(&r, 7)?.unwrap_or_default();
        let default_value = format_pg_column_default(&identity, &generated, expr.as_deref());
        out.push(ColumnMeta {
            info: ColumnInfo { name, data_type, nullable, default_value, comment, primary_key },
            identity,
            generated,
            expr,
        });
    }
    Ok(out)
}

async fn read_sequence_ddl(
    client: &Client,
    schema: &str,
    name: &str,
    qname: &str,
    in_tx: bool,
    known_exists: bool,
) -> Result<String, DatabaseError> {
    const SQL_PG_SEQ: &str = "SELECT data_type::regtype::text, start_value, min_value, max_value, \
        increment_by, cycle, cache_size \
        FROM pg_sequences WHERE schemaname = $1 AND sequencename = $2";
    if in_tx {
        client.batch_execute("SAVEPOINT _docklet_seqmeta").await.map_err(query_error)?;
    }
    match client
        .query_typed_opt(SQL_PG_SEQ, &[(&schema, Type::TEXT), (&name, Type::TEXT)])
        .await
    {
        Ok(Some(r)) => {
            if in_tx {
                let _ = client.batch_execute("RELEASE SAVEPOINT _docklet_seqmeta").await;
            }
            let data_type: Option<String> = col(&r, 0)?;
            let start: i64 = col(&r, 1)?;
            let min: i64 = col(&r, 2)?;
            let max: i64 = col(&r, 3)?;
            let increment: i64 = col(&r, 4)?;
            let cycle: bool = col(&r, 5)?;
            let cache: i64 = col(&r, 6)?;
            Ok(format_pg_sequence_ddl(
                qname,
                data_type.as_deref(),
                start,
                min,
                max,
                increment,
                cycle,
                cache,
            ))
        }
        Ok(None) => {
            if in_tx {
                let _ = client.batch_execute("RELEASE SAVEPOINT _docklet_seqmeta").await;
            }
            if known_exists {
                Ok(format!("CREATE SEQUENCE {qname};"))
            } else {
                Err(DatabaseError::Query {
                    message: format!("sequence {schema}.{name} not found"),
                    sql_state: None,
                })
            }
        }
        Err(err) if is_sqlstate(&err, "42P01") => {
            if in_tx {
                let _ = client
                    .batch_execute("ROLLBACK TO SAVEPOINT _docklet_seqmeta; RELEASE SAVEPOINT _docklet_seqmeta")
                    .await;
            }
            Ok(format!("CREATE SEQUENCE {qname};"))
        }
        Err(err) => {
            if in_tx {
                let _ = client
                    .batch_execute("ROLLBACK TO SAVEPOINT _docklet_seqmeta; RELEASE SAVEPOINT _docklet_seqmeta")
                    .await;
            }
            Err(query_error(err))
        }
    }
}

async fn list_by_relkind(
    client: &Client,
    schema: &str,
    relkinds: &str,
    kind: ObjectKind,
    server: Option<&str>,
    op: &str,
) -> Result<Vec<TableInfo>, DatabaseError> {
    let sql = format!(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relkind IN ({relkinds}) ORDER BY c.relname"
    );
    let rows = client
        .query_typed(&sql, &[(&schema, Type::TEXT)])
        .await
        .map_err(|e| query_error_with_context(e, server, Some(op)))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(TableInfo { schema: schema.into(), name: col(&r, 0)?, kind });
    }
    Ok(out)
}

fn empty_result(
    query_id: QueryId,
    rows_affected: Option<u64>,
    started: Instant,
    in_transaction: bool,
) -> QueryResult {
    QueryResult {
        query_id,
        columns: Vec::new(),
        rows: Vec::new(),
        rows_affected,
        truncated: false,
        elapsed_ms: started.elapsed().as_millis() as u64,
        in_transaction,
    }
}

enum ExtendedOutcome {
    Done(Vec<QueryColumn>, Vec<QueryRow>, Option<u64>, bool),
    /// Read query returned at least one custom/unknown OID that cannot be reliably binary-decoded;
    /// re-run via server-side text protocol (`simple_query_raw`) while preserving real type names.
    NeedsTextFallback(Vec<String>),
}

async fn execute_extended_streaming(
    client: &Client,
    sql: &str,
    max_rows: u32,
    is_read: bool,
    query_id: &QueryId,
) -> Result<ExtendedOutcome, tokio_postgres::Error> {
    let stream = client
        .query_typed_raw(sql, std::iter::empty::<(&(dyn ToSql + Sync), Type)>())
        .await?;
    let mut stream = pin!(stream);
    let mut columns: Vec<QueryColumn> = Vec::new();
    let mut out_rows: Vec<QueryRow> = Vec::with_capacity((max_rows as usize).min(1024));
    let mut truncated = false;

    while let Some(row) = stream.try_next().await? {
        if columns.is_empty() && !row.is_empty() {
            if is_read && row.columns().iter().any(|c| !is_known_binary_type(c.type_())) {
                let type_names = row.columns().iter().map(|c| c.type_().name().to_owned()).collect();
                return Ok(ExtendedOutcome::NeedsTextFallback(type_names));
            }
            columns = row
                .columns()
                .iter()
                .map(|c| QueryColumn {
                    name: c.name().into(),
                    data_type: c.type_().name().into(),
                })
                .collect();
        }
        if out_rows.len() as u32 >= max_rows {
            truncated = true;
            break;
        }
        let mut cells = Vec::with_capacity(row.len());
        for i in 0..row.len() {
            let cell: PgCell = row.try_get(i)?;
            cells.push(cell.0);
        }
        out_rows.push(QueryRow(cells));
    }
    let rows_affected = if truncated || is_read { None } else { stream.rows_affected() };
    let _ = query_id;
    Ok(ExtendedOutcome::Done(columns, out_rows, rows_affected, truncated))
}

async fn execute_simple_streaming(
    client: &Client,
    sql: &str,
    max_rows: u32,
    is_read: bool,
    query_id: &QueryId,
    server: Option<&str>,
    type_hints: Option<&[String]>,
) -> Result<(Vec<QueryColumn>, Vec<QueryRow>, Option<u64>, bool), DatabaseError> {
    let stream = client
        .simple_query_raw(sql)
        .await
        .map_err(|e| map_cancel_or_query(e, query_id, server))?;
    let mut stream = pin!(stream);
    let mut columns: Vec<QueryColumn> = Vec::new();
    let mut out_rows: Vec<QueryRow> = Vec::with_capacity((max_rows as usize).min(1024));
    let mut rows_affected: Option<u64> = None;
    let mut truncated = false;

    let hint_for = |idx: usize| -> String {
        type_hints
            .and_then(|h| h.get(idx))
            .cloned()
            .unwrap_or_else(|| "text".into())
    };

    while let Some(msg) = stream
        .try_next()
        .await
        .map_err(|e| map_cancel_or_query(e, query_id, server))?
    {
        match msg {
            SimpleQueryMessage::RowDescription(desc) => {
                columns = desc
                    .iter()
                    .enumerate()
                    .map(|(i, c)| QueryColumn { name: c.name().into(), data_type: hint_for(i) })
                    .collect();
                out_rows.clear();
                truncated = false;
                rows_affected = None;
            }
            SimpleQueryMessage::Row(row) => {
                if columns.len() != row.columns().len() {
                    columns = row
                        .columns()
                        .iter()
                        .enumerate()
                        .map(|(i, c)| QueryColumn { name: c.name().into(), data_type: hint_for(i) })
                        .collect();
                }
                if out_rows.len() as u32 >= max_rows {
                    truncated = true;
                    break;
                }
                let mut cells = Vec::with_capacity(columns.len());
                for (i, c) in columns.iter().enumerate() {
                    let raw = row
                        .try_get(i)
                        .map_err(|e| query_error_with_context(e, server, None))?;
                    cells.push(decode_pg_text(raw, &c.data_type));
                }
                out_rows.push(QueryRow(cells));
            }
            SimpleQueryMessage::CommandComplete(n) if !is_read || columns.is_empty() => {
                rows_affected = Some(n);
            }
            _ => {}
        }
    }
    Ok((columns, out_rows, rows_affected, truncated))
}

#[async_trait]
impl DatabaseDriver for PostgresDriver {
    fn kind(&self) -> DatabaseKind {
        DatabaseKind::Postgres
    }

    async fn check(&self) -> Result<String, DatabaseError> {
        Ok("内置 Rust 实现（tokio-postgres + rustls），支持 TLS 1.3，无需安装 libpq".into())
    }

    async fn connect(
        &self,
        config: ConnectionConfig,
        secret: Option<Secret>,
    ) -> Result<ConnectionSummary, DatabaseError> {
        let session = self.run_on_rt(async move { Ok(Arc::new(open_pg(config, secret).await?)) }).await?;
        let server_version = session.server_version.clone();
        let id = ConnectionId(format!("postgres-{}", self.next.fetch_add(1, Ordering::SeqCst)));
        lock(&self.sessions).insert(id.clone(), session);
        Ok(ConnectionSummary { id, kind: DatabaseKind::Postgres, server_version })
    }

    async fn test_connection(
        &self,
        config: ConnectionConfig,
        secret: Option<Secret>,
    ) -> Result<ConnectionSummary, DatabaseError> {
        self.run_on_rt(async move {
            let session = open_pg(config, secret).await?;
            Ok(ConnectionSummary {
                id: ConnectionId("test".into()),
                kind: DatabaseKind::Postgres,
                server_version: session.server_version.clone(),
            })
        })
        .await
    }

    async fn disconnect(&self, id: &ConnectionId) -> Result<(), DatabaseError> {
        let session = lock(&self.sessions)
            .remove(id)
            .ok_or_else(|| DatabaseError::UnknownConnection { connection: id.clone() })?;
        lock(&self.running).retain(|(cid, _), _| cid != id);
        self.run_on_rt(async move {
            let has_active = lock(&session.active).0.is_some();
            if has_active || session.client.try_lock().is_err() {
                // Best-effort out-of-band cancel using matching TLS mode so slow queries unblock.
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    session.cancel_query_remote(),
                )
                .await;
                // Brief grace window for the cancelled query to unwind and roll back cleanly.
                match tokio::time::timeout(Duration::from_millis(250), session.client.lock()).await {
                    Ok(client) => {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(1),
                            session.end_tx(&client, false),
                        )
                        .await;
                    }
                    Err(_) => {
                        // Connection is wedged; tear down the socket immediately so disconnect never hangs.
                        session.conn_abort.abort();
                    }
                }
            } else if let Ok(client) = session.client.try_lock() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    session.end_tx(&client, false),
                )
                .await;
            }
            Ok(())
        })
        .await
    }

    async fn list_schemas(&self, id: &ConnectionId) -> Result<Vec<SchemaInfo>, DatabaseError> {
        let session = self.session(id)?;
        self.run_on_rt(async move {
            let client = session.client.lock().await;
            let rows = client
                .query_typed(
                    "SELECT nspname FROM pg_namespace \
                     WHERE nspname NOT LIKE 'pg_%' \
                       AND nspname NOT IN ('information_schema', 'crdb_internal', 'polar_catalog', \
                                           'dbe_perf', 'dbe_pldeveloper', 'cstore', 'pkg_service', 'db4ai') \
                     ORDER BY nspname",
                    &[],
                )
                .await
                .map_err(|e| query_error_with_context(e, session.server_label(), Some("list_schemas")))?;
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                out.push(SchemaInfo { name: col(&r, 0)? });
            }
            Ok(out)
        })
        .await
    }

    async fn list_tables(
        &self,
        id: &ConnectionId,
        schema: &str,
    ) -> Result<Vec<TableInfo>, DatabaseError> {
        let session = self.session(id)?;
        let schema = schema.to_owned();
        self.run_on_rt(async move {
            let client = session.client.lock().await;
            list_by_relkind(
                &client,
                &schema,
                "'r', 'p', 'f'",
                ObjectKind::Table,
                session.server_label(),
                "list_tables",
            )
            .await
        })
        .await
    }

    async fn list_views(
        &self,
        id: &ConnectionId,
        schema: &str,
    ) -> Result<Vec<TableInfo>, DatabaseError> {
        let session = self.session(id)?;
        let schema = schema.to_owned();
        self.run_on_rt(async move {
            let client = session.client.lock().await;
            list_by_relkind(
                &client,
                &schema,
                "'v', 'm'",
                ObjectKind::View,
                session.server_label(),
                "list_views",
            )
            .await
        })
        .await
    }

    async fn describe_table(
        &self,
        id: &ConnectionId,
        schema: &str,
        table: &str,
    ) -> Result<TableDescription, DatabaseError> {
        let session = self.session(id)?;
        let (schema, table) = (schema.to_owned(), table.to_owned());
        self.run_on_rt(async move {
            let client = session.client.lock().await;
            let srv = session.server_label();
            let (oid, rk) = lookup_relation(
                &client,
                &schema,
                &table,
                "'r', 'p', 'f', 'v', 'm'",
                srv,
                "describe_table",
            )
            .await?
            .ok_or_else(|| DatabaseError::Query {
                message: format!("table or view {schema}.{table} not found"),
                sql_state: None,
            })?;
            let metas = read_columns_meta_by_oid(
                &client,
                oid,
                session.in_tx.load(Ordering::SeqCst),
                srv,
                "describe_table",
            )
            .await?;
            let columns = metas.into_iter().map(|m| m.info).collect();
            let kind = if rk == "v" || rk == "m" { ObjectKind::View } else { ObjectKind::Table };
            Ok(TableDescription { table: TableInfo { schema, name: table, kind }, columns })
        })
        .await
    }

    async fn describe_details(
        &self,
        id: &ConnectionId,
        schema: &str,
        table: &str,
    ) -> Result<TableDetails, DatabaseError> {
        let session = self.session(id)?;
        let (schema, table) = (schema.to_owned(), table.to_owned());
        self.run_on_rt(async move {
            let client = session.client.lock().await;
            let in_tx = session.in_tx.load(Ordering::SeqCst);
            let srv = session.server_label();

            // Full relation metadata + stats query; degrades cleanly to minimal pg_class lookup on
            // PG-compatible derivatives (e.g. CockroachDB, Greenplum, PolarDB-O, openGauss) where
            // pg_total_relation_size / pg_stat_user_tables / pg_tablespace may be absent.
            let full_rows = query_optional_rows(
                &client,
                "SELECT c.oid, c.relkind::text, obj_description(c.oid, 'pg_class'), \
                 c.reltuples::bigint, \
                 CASE WHEN c.relkind IN ('r', 'p', 'm') THEN pg_total_relation_size(c.oid)::bigint END, \
                 ts.spcname, c.relpersistence::text, to_char(st.last_analyze, 'YYYY-MM-DD HH24:MI:SS'), \
                 CASE WHEN c.relkind IN ('v', 'm') THEN pg_get_viewdef(c.oid, true) END \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 LEFT JOIN pg_tablespace ts ON ts.oid = c.reltablespace \
                 LEFT JOIN pg_stat_user_tables st ON st.relid = c.oid \
                 WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p', 'f', 'v', 'm')",
                &[(&schema, Type::TEXT), (&table, Type::TEXT)],
                in_tx,
                srv,
                "describe_details",
            )
            .await?;

            let (oid, relkind, mut details) = if let Some(rows) = full_rows {
                let m = rows.into_iter().next().ok_or_else(|| DatabaseError::Query {
                    message: format!("{schema}.{table} 不存在"),
                    sql_state: None,
                })?;
                let oid: u32 = col(&m, 0)?;
                let relkind: String = col(&m, 1)?;
                let details = TableDetails {
                    comment: col(&m, 2)?,
                    view_query: col(&m, 8)?,
                    stats: TableStats {
                        num_rows: col::<Option<i64>>(&m, 3)?.filter(|n| *n >= 0),
                        size_bytes: col(&m, 4)?,
                        tablespace: col(&m, 5)?,
                        partitioned: relkind == "p",
                        temporary: col::<Option<String>>(&m, 6)?.as_deref() == Some("t"),
                        created: None,
                        last_ddl: None,
                        last_analyzed: col(&m, 7)?,
                    },
                    ..TableDetails::default()
                };
                (oid, relkind, details)
            } else {
                let (oid, relkind) = lookup_relation(
                    &client,
                    &schema,
                    &table,
                    "'r', 'p', 'f', 'v', 'm'",
                    srv,
                    "describe_details",
                )
                .await?
                        .ok_or_else(|| DatabaseError::Query {
                            message: format!("{schema}.{table} 不存在"),
                            sql_state: None,
                        })?;
                let view_query = if relkind == "v" || relkind == "m" {
                    query_optional_rows(
                        &client,
                        "SELECT pg_get_viewdef($1::oid, true)",
                        &[(&oid, Type::OID)],
                        in_tx,
                        srv,
                        "describe_details.viewdef",
                    )
                    .await?
                    .and_then(|rows| rows.into_iter().next())
                    .and_then(|r| col::<Option<String>>(&r, 0).ok().flatten())
                } else {
                    None
                };
                let details = TableDetails {
                    view_query,
                    stats: TableStats {
                        partitioned: relkind == "p",
                        ..TableStats::default()
                    },
                    ..TableDetails::default()
                };
                (oid, relkind, details)
            };

            if relkind != "v" {
                if let Some(idx_rows) = query_optional_rows(
                    &client,
                    "SELECT ic.relname, i.indisunique, am.amname, i.indisvalid, con.conname, \
                     ARRAY(SELECT pg_get_indexdef(i.indexrelid, k, true) FROM generate_series(1, i.indnatts) AS k ORDER BY k) \
                     FROM pg_index i \
                     JOIN pg_class ic ON ic.oid = i.indexrelid \
                     JOIN pg_am am ON am.oid = ic.relam \
                     LEFT JOIN pg_constraint con \
                       ON con.conindid = i.indexrelid \
                      AND con.conrelid = i.indrelid \
                      AND con.contype IN ('p', 'u', 'x') \
                     WHERE i.indrelid = $1 ORDER BY ic.relname",
                    &[(&oid, Type::OID)],
                    in_tx,
                    srv,
                    "describe_details.indexes",
                )
                .await?
                {
                    for r in idx_rows {
                        let key_defs: Vec<String> = col::<Option<Vec<String>>>(&r, 5)?.unwrap_or_default();
                        details.indexes.push(IndexInfo {
                            name: col(&r, 0)?,
                            unique: col(&r, 1)?,
                            index_type: col::<String>(&r, 2)?.to_ascii_uppercase(),
                            status: if col::<bool>(&r, 3)? { "VALID" } else { "INVALID" }.into(),
                            constraint: col(&r, 4)?,
                            columns: key_defs.iter().map(|d| parse_pg_index_col(d)).collect(),
                        });
                    }
                }

                if let Some(con_rows) = query_optional_rows(
                    &client,
                    "SELECT con.conname, con.contype::text, con.convalidated, pg_get_constraintdef(con.oid, true), \
                     ARRAY(SELECT a.attname FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord) JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum ORDER BY u.ord), \
                     rn.nspname, rc.relname, \
                     ARRAY(SELECT a.attname FROM unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord) JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = u.attnum ORDER BY u.ord), \
                     con.confdeltype \
                     FROM pg_constraint con \
                     LEFT JOIN pg_class rc ON rc.oid = con.confrelid \
                     LEFT JOIN pg_namespace rn ON rn.oid = rc.relnamespace \
                     WHERE con.conrelid = $1 AND con.contype IN ('p', 'u', 'c', 'f') \
                     ORDER BY CASE con.contype WHEN 'p' THEN 1 WHEN 'u' THEN 2 WHEN 'f' THEN 3 ELSE 4 END, con.conname",
                    &[(&oid, Type::OID)],
                    in_tx,
                    srv,
                    "describe_details.constraints",
                )
                .await?
                {
                    for r in con_rows {
                        let contype: String = col(&r, 1)?;
                        let kind = match contype.as_str() {
                            "p" => ConstraintKind::PrimaryKey,
                            "u" => ConstraintKind::Unique,
                            "f" => ConstraintKind::ForeignKey,
                            _ => ConstraintKind::Check,
                        };
                        let condition = if kind == ConstraintKind::Check {
                            col::<Option<String>>(&r, 3)?.map(|s| strip_check_condition(&s))
                        } else {
                            None
                        };
                        let references = if kind == ConstraintKind::ForeignKey {
                            match (col::<Option<String>>(&r, 5)?, col::<Option<String>>(&r, 6)?) {
                                (Some(ref_schema), Some(ref_table)) => Some(ForeignKeyTarget {
                                    schema: ref_schema,
                                    table: ref_table,
                                    columns: col::<Option<Vec<String>>>(&r, 7)?.unwrap_or_default(),
                                    on_delete: delete_action(col::<Option<i8>>(&r, 8)?.unwrap_or(b' ' as i8))
                                        .into(),
                                }),
                                _ => None,
                            }
                        } else {
                            None
                        };
                        details.constraints.push(ConstraintInfo {
                            name: col(&r, 0)?,
                            kind,
                            columns: col::<Option<Vec<String>>>(&r, 4)?.unwrap_or_default(),
                            enabled: true,
                            validated: col(&r, 2)?,
                            generated_name: false,
                            condition,
                            references,
                        });
                    }
                }

                if let Some(ref_rows) = query_optional_rows(
                    &client,
                    "SELECT con.conname, fn.nspname, fc.relname, \
                     ARRAY(SELECT a.attname FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord) JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum ORDER BY u.ord), \
                     ARRAY(SELECT a.attname FROM unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord) JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = u.attnum ORDER BY u.ord), \
                     con.confdeltype \
                     FROM pg_constraint con \
                     JOIN pg_class fc ON fc.oid = con.conrelid \
                     JOIN pg_namespace fn ON fn.oid = fc.relnamespace \
                     WHERE con.confrelid = $1 AND con.contype = 'f' \
                     ORDER BY fn.nspname, fc.relname, con.conname",
                    &[(&oid, Type::OID)],
                    in_tx,
                    srv,
                    "describe_details.referenced_by",
                )
                .await?
                {
                    for r in ref_rows {
                        details.referenced_by.push(ReferencingKey {
                            name: col(&r, 0)?,
                            schema: col(&r, 1)?,
                            table: col(&r, 2)?,
                            columns: col::<Option<Vec<String>>>(&r, 3)?.unwrap_or_default(),
                            referenced_columns: col::<Option<Vec<String>>>(&r, 4)?.unwrap_or_default(),
                            on_delete: delete_action(col::<Option<i8>>(&r, 5)?.unwrap_or(b' ' as i8))
                                .into(),
                            enabled: true,
                        });
                    }
                }
            }

            // Load triggers for tables, materialized views, AND views (best-effort on derivatives).
            if let Some(trg_rows) = query_optional_rows(
                &client,
                "SELECT t.tgname, t.tgenabled::text, t.tgtype, pg_get_triggerdef(t.oid, true) \
                 FROM pg_trigger t WHERE t.tgrelid = $1 AND NOT t.tgisinternal ORDER BY t.tgname",
                &[(&oid, Type::OID)],
                in_tx,
                srv,
                "describe_details.triggers",
            )
            .await?
            {
                for r in trg_rows {
                    let (timing, event) = decode_pg_trigger_type(col(&r, 2)?);
                    details.triggers.push(TriggerInfo {
                        name: col(&r, 0)?,
                        timing,
                        event,
                        enabled: col::<Option<String>>(&r, 1)?.as_deref() != Some("D"),
                        source: col::<Option<String>>(&r, 3)?.unwrap_or_default(),
                    });
                }
            }
            Ok(details)
        })
        .await
    }

    async fn object_ddl(
        &self,
        id: &ConnectionId,
        schema: &str,
        name: &str,
    ) -> Result<String, DatabaseError> {
        let e = self.export_ddl(id, schema, "AUTO", name).await?;
        Ok(if e.foreign_keys.is_empty() {
            e.ddl
        } else {
            format!("{}\n\n{}", e.ddl, e.foreign_keys)
        })
    }

    async fn list_objects(
        &self,
        id: &ConnectionId,
        schema: &str,
    ) -> Result<Vec<SchemaObject>, DatabaseError> {
        let session = self.session(id)?;
        let schema = schema.to_owned();
        self.run_on_rt(async move {
            let client = session.client.lock().await;
            let in_tx = session.in_tx.load(Ordering::SeqCst);
            let srv = session.server_label();

            if let Some(rows) = query_optional_rows(
                &client,
                "SELECT CASE c.relkind \
                   WHEN 'r' THEN 'TABLE' WHEN 'p' THEN 'TABLE' WHEN 'f' THEN 'TABLE' \
                   WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'VIEW' \
                   WHEN 'S' THEN 'SEQUENCE' END AS kind, \
                 c.relname, \
                 COALESCE(ARRAY_AGG(DISTINCT rc.relname ORDER BY rc.relname) FILTER (WHERE rn.oid IS NOT NULL), ARRAY[]::text[]) \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 LEFT JOIN pg_constraint con ON con.conrelid = c.oid AND con.contype = 'f' \
                 LEFT JOIN pg_class rc ON rc.oid = con.confrelid \
                 LEFT JOIN pg_namespace rn ON rn.oid = rc.relnamespace AND rn.nspname = $1 \
                 WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'f', 'v', 'm', 'S') \
                 GROUP BY c.oid, c.relkind, c.relname ORDER BY kind, c.relname",
                &[(&schema, Type::TEXT)],
                in_tx,
                srv,
                "list_objects",
            )
            .await?
            {
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    out.push(SchemaObject {
                        kind: col(&r, 0)?,
                        name: col(&r, 1)?,
                        references: col::<Option<Vec<String>>>(&r, 2)?.unwrap_or_default(),
                    });
                }
                return Ok(out);
            }

            // Fallback without FILTER / ARRAY_AGG for older PG forks or minimal pgwire engines.
            let rows = client
                .query_typed(
                    "SELECT CASE c.relkind \
                       WHEN 'r' THEN 'TABLE' WHEN 'p' THEN 'TABLE' WHEN 'f' THEN 'TABLE' \
                       WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'VIEW' \
                       WHEN 'S' THEN 'SEQUENCE' END AS kind, \
                     c.relname \
                     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                     WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'f', 'v', 'm', 'S') \
                     ORDER BY kind, c.relname",
                    &[(&schema, Type::TEXT)],
                )
                .await
                .map_err(|e| query_error_with_context(e, srv, Some("list_objects")))?;
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                out.push(SchemaObject {
                    kind: col(&r, 0)?,
                    name: col(&r, 1)?,
                    references: Vec::new(),
                });
            }
            Ok(out)
        })
        .await
    }

    async fn export_ddl(
        &self,
        id: &ConnectionId,
        schema: &str,
        kind: &str,
        name: &str,
    ) -> Result<ExportedDdl, DatabaseError> {
        let session = self.session(id)?;
        let (schema, kind, name) = (schema.to_owned(), kind.to_owned(), name.to_owned());
        self.run_on_rt(async move {
            let client = session.client.lock().await;
            let in_tx = session.in_tx.load(Ordering::SeqCst);
            let srv = session.server_label();
            let qname = format!("{}.{}", quote_ident(&schema), quote_ident(&name));
            if kind.eq_ignore_ascii_case("SEQUENCE") {
                let ddl = read_sequence_ddl(&client, &schema, &name, &qname, in_tx, false).await?;
                return Ok(ExportedDdl { ddl, foreign_keys: String::new() });
            }
            let (oid, relkind) = lookup_relation(
                &client,
                &schema,
                &name,
                "'r', 'p', 'f', 'v', 'm', 'S'",
                srv,
                "export_ddl",
            )
            .await?
            .ok_or_else(|| DatabaseError::Query {
                message: format!("object {schema}.{name} not found"),
                sql_state: None,
            })?;
            if relkind == "S" {
                let ddl = read_sequence_ddl(&client, &schema, &name, &qname, in_tx, true).await?;
                return Ok(ExportedDdl { ddl, foreign_keys: String::new() });
            }
            if relkind == "v" || relkind == "m" {
                let row = client
                    .query_typed_one("SELECT pg_get_viewdef($1::oid, true)", &[(&oid, Type::OID)])
                    .await
                    .map_err(|e| query_error_with_context(e, srv, Some("export_ddl.view")))?;
                let def: String = col::<Option<String>>(&row, 0)?.unwrap_or_default();
                let head = if relkind == "m" {
                    "CREATE MATERIALIZED VIEW"
                } else {
                    "CREATE OR REPLACE VIEW"
                };
                return Ok(ExportedDdl {
                    ddl: format!("{head} {qname} AS\n{};", def.trim().trim_end_matches(';')),
                    foreign_keys: String::new(),
                });
            }
            let cols = read_columns_meta_by_oid(&client, oid, in_tx, srv, "export_ddl").await?;
            let mut col_lines: Vec<String> = cols
                .iter()
                .map(|c| {
                    format_pg_column_ddl(
                        &c.info.name,
                        &c.info.data_type,
                        c.info.nullable,
                        &c.identity,
                        &c.generated,
                        c.expr.as_deref(),
                    )
                })
                .collect();
            let mut fks = Vec::new();
            if let Some(con_rows) = query_optional_rows(
                &client,
                "SELECT con.contype::text, con.conname, pg_get_constraintdef(con.oid, true) \
                 FROM pg_constraint con \
                 WHERE con.conrelid = $1 AND con.contype IN ('p', 'u', 'c', 'f') \
                 ORDER BY CASE con.contype WHEN 'p' THEN 1 WHEN 'u' THEN 2 WHEN 'c' THEN 3 ELSE 4 END, con.conname",
                &[(&oid, Type::OID)],
                in_tx,
                srv,
                "export_ddl.constraints",
            )
            .await?
            {
                for r in con_rows {
                    let ct: String = col(&r, 0)?;
                    let cn: String = col(&r, 1)?;
                    let def: String = col::<Option<String>>(&r, 2)?.unwrap_or_default();
                    if ct == "f" {
                        fks.push(format!("ALTER TABLE {qname} ADD CONSTRAINT {} {def};", quote_ident(&cn)));
                    } else {
                        col_lines.push(format!("  CONSTRAINT {} {def}", quote_ident(&cn)));
                    }
                }
            }
            let mut parts = vec![format!("CREATE TABLE {qname} (\n{}\n);", col_lines.join(",\n"))];
            if let Some(idx_rows) = query_optional_rows(
                &client,
                "SELECT pg_get_indexdef(i.indexrelid) \
                 FROM pg_index i \
                 JOIN pg_class ic ON ic.oid = i.indexrelid \
                 LEFT JOIN pg_constraint con \
                   ON con.conindid = i.indexrelid \
                  AND con.conrelid = i.indrelid \
                  AND con.contype IN ('p', 'u', 'x') \
                 WHERE i.indrelid = $1 AND con.oid IS NULL \
                 ORDER BY ic.relname",
                &[(&oid, Type::OID)],
                in_tx,
                srv,
                "export_ddl.indexes",
            )
            .await?
            {
                for r in idx_rows {
                    let idx_def: String = col::<Option<String>>(&r, 0)?.unwrap_or_default();
                    if !idx_def.trim().is_empty() {
                        parts.push(format!("{};", idx_def.trim().trim_end_matches(';')));
                    }
                }
            }
            Ok(ExportedDdl { ddl: parts.join("\n\n"), foreign_keys: fks.join("\n") })
        })
        .await
    }

    async fn execute_query(
        &self,
        id: &ConnectionId,
        request: QueryRequest,
    ) -> Result<QueryResult, DatabaseError> {
        let started = Instant::now();
        let sql = strip_terminator(&request.sql).to_owned();
        let session = self.session(id)?;
        if is_empty_sql(&sql) {
            return Ok(empty_result(
                request.query_id,
                None,
                started,
                session.in_tx.load(Ordering::SeqCst),
            ));
        }
        let (is_read, tx_cmd) = (is_read_sql(&sql), transaction_control(&sql));
        if !is_read && !request.allow_mutation && tx_cmd.is_none() {
            return Err(DatabaseError::MutationNotConfirmed);
        }

        let key = (id.clone(), request.query_id.clone());
        let running = Arc::clone(&self.running);
        lock(&running).insert(key.clone(), Arc::clone(&session));

        self.run_on_rt(async move {
            struct RunGuard {
                running: RunningMap,
                key: (ConnectionId, QueryId),
                session: Arc<Session>,
            }
            impl Drop for RunGuard {
                fn drop(&mut self) {
                    lock(&self.running).remove(&self.key);
                    let mut st = lock(&self.session.active);
                    if st.0.as_ref() == Some(&self.key.1) {
                        st.0 = None;
                    }
                    st.1.remove(&self.key.1);
                }
            }
            let _guard = RunGuard { running, key, session: Arc::clone(&session) };

            let client = session.client.lock().await;
            {
                let mut st = lock(&session.active);
                if st.1.remove(&request.query_id) {
                    return Err(DatabaseError::Cancelled { query: request.query_id });
                }
                st.0 = Some(request.query_id.clone());
            }

            let srv = session.server_label();
            if let Some(cmd) = tx_cmd {
                match cmd {
                    "begin" => {
                        client
                            .batch_execute(&sql)
                            .await
                            .map_err(|e| map_cancel_or_query(e, &request.query_id, srv))?;
                        session.in_tx.store(true, Ordering::SeqCst);
                        return Ok(empty_result(request.query_id, None, started, true));
                    }
                    "commit" | "rollback" => {
                        let res = client
                            .batch_execute(&sql)
                            .await
                            .map_err(|e| map_cancel_or_query(e, &request.query_id, srv));
                        session.in_tx.store(false, Ordering::SeqCst);
                        res?;
                        return Ok(empty_result(request.query_id, None, started, false));
                    }
                    "commit_chain" | "rollback_chain" => {
                        match client.batch_execute(&sql).await {
                            Ok(()) => {
                                session.in_tx.store(true, Ordering::SeqCst);
                                return Ok(empty_result(request.query_id, None, started, true));
                            }
                            Err(e) => {
                                if e.is_closed() {
                                    session.in_tx.store(false, Ordering::SeqCst);
                                }
                                return Err(map_cancel_or_query(e, &request.query_id, srv));
                            }
                        }
                    }
                    _ => {}
                }
            }

            if !is_read {
                session.begin_if_needed(&client).await?;
            }

            let (columns, out_rows, rows_affected, truncated) = if uses_extended_query(&sql) {
                match execute_extended_streaming(
                    &client,
                    &sql,
                    request.max_rows,
                    is_read,
                    &request.query_id,
                )
                .await
                {
                    Ok(ExtendedOutcome::Done(cols, rows, affected, trunc)) => {
                        (cols, rows, affected, trunc)
                    }
                    Ok(ExtendedOutcome::NeedsTextFallback(type_hints)) => {
                        execute_simple_streaming(
                            &client,
                            &sql,
                            request.max_rows,
                            is_read,
                            &request.query_id,
                            srv,
                            Some(&type_hints),
                        )
                        .await?
                    }
                    // Never swallow query cancellation (`57014`); only fall back on extended-protocol
                    // unsupported (`0A000`) outside a transaction.
                    Err(err)
                        if !session.in_tx.load(Ordering::SeqCst)
                            && is_sqlstate(&err, "0A000") =>
                    {
                        execute_simple_streaming(
                            &client,
                            &sql,
                            request.max_rows,
                            is_read,
                            &request.query_id,
                            srv,
                            None,
                        )
                        .await?
                    }
                    Err(err) => return Err(map_cancel_or_query(err, &request.query_id, srv)),
                }
            } else {
                execute_simple_streaming(
                    &client,
                    &sql,
                    request.max_rows,
                    is_read,
                    &request.query_id,
                    srv,
                    None,
                )
                .await?
            };

            Ok(QueryResult {
                query_id: request.query_id,
                columns,
                rows: out_rows,
                rows_affected,
                truncated,
                elapsed_ms: started.elapsed().as_millis() as u64,
                in_transaction: session.in_tx.load(Ordering::SeqCst),
            })
        })
        .await
    }

    async fn cancel_query(
        &self,
        id: &ConnectionId,
        query: &QueryId,
    ) -> Result<(), DatabaseError> {
        let session = lock(&self.running)
            .get(&(id.clone(), query.clone()))
            .cloned()
            .ok_or_else(|| DatabaseError::UnknownQuery { query: query.clone() })?;
        let is_active = {
            let mut st = lock(&session.active);
            if st.0.as_ref() == Some(query) {
                true
            } else {
                st.1.insert(query.clone());
                false
            }
        };
        if is_active {
            self.run_on_rt(async move {
                tokio::time::timeout(Duration::from_secs(5), session.cancel_query_remote())
                    .await
                    .unwrap_or_else(|_| {
                        Err(DatabaseError::Query {
                            message: "cancel_query timed out".into(),
                            sql_state: None,
                        })
                    })
            })
            .await?;
        }
        Ok(())
    }

    async fn set_auto_commit(&self, id: &ConnectionId, on: bool) -> Result<(), DatabaseError> {
        let session = self.session(id)?;
        self.run_on_rt(async move {
            let client = session.client.lock().await;
            if on {
                session.end_tx(&client, true).await?;
            }
            session.auto_commit.store(on, Ordering::SeqCst);
            Ok(())
        })
        .await
    }

    async fn commit(&self, id: &ConnectionId) -> Result<(), DatabaseError> {
        let session = self.session(id)?;
        self.run_on_rt(async move {
            let client = session.client.lock().await;
            session.end_tx(&client, true).await
        })
        .await
    }

    async fn rollback(&self, id: &ConnectionId) -> Result<(), DatabaseError> {
        let session = self.session(id)?;
        self.run_on_rt(async move {
            let client = session.client.lock().await;
            session.end_tx(&client, false).await
        })
        .await
    }
}
