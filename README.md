# docklet-ext-postgres

[Docklet](https://github.com/docklet-db/docklet-app) 的 PostgreSQL 数据库驱动，基于纯 Rust `tokio-postgres` 与 `rustls`（`ring`）实现，**无需安装 `libpq` 客户端或系统 OpenSSL**。支持 PostgreSQL 10 至 17，原生支持 TLS 1.3 与 PgBouncer / Supabase Transaction Pooling，预编译发布覆盖 macOS（`arm64` / `x64`）、Linux（`x64`）与 Windows（`x64` / `arm64`）。

## 安装

在 Docklet 的 **设置 → 驱动** 中手动下载安装或升级（永不静默自动更新），也可以本地构建后选择 **从目录安装…**。

## 功能特性

驱动作为独立进程运行，实现 [docklet-driver-api](https://github.com/docklet-db/docklet-driver-api) 协议，支持：

- **纯 Rust TLS 1.3 / 1.2**：基于 `rustls` + `tokio-rustls`，支持 DNS 主机名与 IP 字面量、自签名证书、`Prefer` 明文回退，以及 RFC 5929 `tls-server-end-point` 通道绑定（支持 `scram-sha-256-plus`）。
- **PgBouncer / Supabase 兼容与流式查询**：全部元数据与查询路径均采用匿名单往返查询（无命名 prepared statement），支持流式截断（`max_rows`）防止大表 OOM，并在手动事务与 `RETURNING` 中保留完整列类型信息。
- **完整元数据与 DDL**：通过 `pg_catalog` 读取模式、表（含分区表与外部表）、视图（含 `INSTEAD OF` 触发器）、物化视图、序列（`pg_sequences`）、列（含 `GENERATED ALWAYS AS (...) STORED` 与 `IDENTITY`）、索引、约束、外键、被引用外键、触发器与表统计信息。
- **查询、事务与非阻塞断开**：基于 `CancelToken` 的即时取消、断开时自动尽力取消慢查询、完整的 `BEGIN` / `START TRANSACTION` / `COMMIT` / `ROLLBACK` / `ABORT` / `AND CHAIN` 事务状态跟踪。
- **安全护栏**：支持嵌套注释、严格美元引号词法、锁行子句（`FOR UPDATE` / `FOR SHARE` / `FOR KEY SHARE` / `FOR NO KEY UPDATE`）与修改型 CTE 的 SQL 读写守卫、非有限浮点安全编码，附带契约、Mock 协议与属性测试。

## 本地开发与测试

```sh
cargo test
./scripts/package.sh    # 打包到 dist/postgres，可在 Docklet 设置里「从目录安装」
```

## 发布

同步更新 `Cargo.toml` 与 `manifest.json` 中的 `version`，推送后打 tag `v<version>`。GitHub Actions 会构建多平台安装包并连同 `driver.json` 发布到 Releases。

## License

[MIT](./LICENSE)
