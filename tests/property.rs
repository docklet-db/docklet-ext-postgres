use docklet_driver_api::Value;
use docklet_ext_postgres::tls::tls_server_end_point_hash;
use docklet_ext_postgres::{
    decode_pg_binary, decode_pg_bytea, decode_pg_text, decode_pg_trigger_type,
    format_pg_column_ddl, format_pg_column_default, format_pg_sequence_ddl, is_empty_sql,
    is_read_sql, parse_pg_index_col, quote_ident, strip_check_condition, transaction_control,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio_postgres::types::Type;

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
    fn pick<'a, T>(&mut self, s: &'a [T]) -> &'a T {
        &s[self.range(s.len())]
    }
}

#[test]
fn prop_pg_classifier_nested_comments_dollar_quotes_and_smuggling() {
    let mut rng = Rng(0x9057_0001);
    let prefixes = ["", "\u{FEFF}", "-- c\n", "/* a /* b */ c */ "];
    let dmls = [
        "DROP TABLE t",
        "DELETE FROM t",
        "INSERT INTO t VALUES (1)",
        "UPDATE t SET a = 1",
    ];
    let tags = ["", "body", "tag_1", "_fn"];
    for _ in 0..150 {
        let p = *rng.pick(&prefixes);
        let dml = *rng.pick(&dmls);
        let tag = *rng.pick(&tags);
        assert!(!is_read_sql(&format!("/* /* */ SELECT */ {dml}")));
        assert!(!is_read_sql(&format!("{p}SELECT 1; {dml}")));
        assert!(!is_read_sql(&format!("{p}WITH d AS ({dml} RETURNING *) SELECT * FROM d")));
        assert!(!is_read_sql(&format!("{p}EXPLAIN ANALYZE SELECT 1")));
        assert!(!is_read_sql(&format!("{p}EXPLAIN ANALYSE SELECT 1")));
        assert!(!is_read_sql(&format!("{p}SELECT * INTO tmp_t FROM users")));
        assert!(!is_read_sql(&format!("{p}SELECT * FROM users FOR UPDATE")));
        assert!(!is_read_sql(&format!("{p}SELECT * FROM users FOR NO KEY UPDATE")));
        assert!(!is_read_sql(&format!("{p}SELECT * FROM users FOR SHARE")));
        assert!(!is_read_sql(&format!("{p}SELECT * FROM users FOR KEY SHARE")));
        // WITH ... FOR SHARE / FOR KEY SHARE / FOR UPDATE must also be blocked!
        assert!(!is_read_sql(&format!("{p}WITH c AS (SELECT * FROM users FOR SHARE) SELECT * FROM c")));
        assert!(!is_read_sql(&format!("{p}WITH c AS (SELECT * FROM users FOR KEY SHARE) SELECT * FROM c")));
        assert!(!is_read_sql(&format!("{p}WITH c AS (SELECT * FROM users FOR NO KEY UPDATE) SELECT * FROM c")));
        // Valid read queries that previously triggered false positives or were rejected:
        assert!(is_read_sql(&format!("{p}TABLE public.users")));
        assert!(is_read_sql(&format!("{p}SELECT substring(x FROM 1 FOR 3) AS key")));
        assert!(is_read_sql(&format!("{p}SELECT substring(x FROM 1 FOR 3) key")));
        assert!(is_read_sql(&format!("{p}SELECT substring(x FROM 1 FOR key) FROM t")));
        // Strings (regular, E'...', and valid $tag$...$tag$) containing `; DROP TABLE` remain Read.
        assert!(is_read_sql(&format!("{p}SELECT ${tag}${dml}; DROP TABLE x${tag}$")));
        assert!(is_read_sql(&format!("{p}SELECT E'a\\'b; {dml}'")));
        // Invalid dollar-quote tags (digit start or attached to identifier/digit) MUST NOT hide `; dml`!
        assert!(!is_read_sql(&format!("{p}SELECT $1$x; {dml}; $1$")));
        assert!(!is_read_sql(&format!("{p}SELECT foo$tag$x; {dml}; $tag$")));
        assert!(!is_read_sql(&format!("{p}SELECT 1$tag$x; {dml}; $tag$")));

        assert_eq!(transaction_control(&format!("{p}ROLLBACK\tTO\tsp1")), None);
        assert_eq!(transaction_control(&format!("{p}ROLLBACK TO SAVEPOINT sp1")), None);
        assert_eq!(transaction_control(&format!("{p}COMMIT; {dml}")), None);
        assert_eq!(transaction_control(&format!("{p}END TRANSACTION;")), Some("commit"));
        assert_eq!(transaction_control(&format!("{p}ROLLBACK WORK")), Some("rollback"));
    }
}

#[test]
fn transaction_control_and_empty_sql_coverage() {
    // Empty / comment-only SQL
    for s in ["", "   ", "\u{FEFF}\n\t ", ";;;", "-- comment only", "/* a /* b */ c */ ; "] {
        assert!(is_empty_sql(s), "expected empty SQL for {s:?}");
        assert!(!is_read_sql(s));
    }
    for s in ["SELECT 1", "TABLE t", "123", "BEGIN"] {
        assert!(!is_empty_sql(s), "expected non-empty SQL for {s:?}");
    }

    // Begin variants
    for s in [
        "BEGIN",
        "BEGIN WORK",
        "BEGIN TRANSACTION",
        "BEGIN ISOLATION LEVEL SERIALIZABLE",
        "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY, DEFERRABLE",
        "START TRANSACTION",
        "START TRANSACTION READ WRITE, NOT DEFERRABLE",
    ] {
        assert_eq!(transaction_control(s), Some("begin"), "failed on {s}");
    }
    assert_eq!(transaction_control("BEGIN ATOMIC SELECT 1 END"), None);

    // Commit / Rollback / Abort / AND [NO] CHAIN
    for s in ["COMMIT", "COMMIT WORK", "COMMIT TRANSACTION", "COMMIT AND NO CHAIN", "END", "END WORK AND NO CHAIN"] {
        assert_eq!(transaction_control(s), Some("commit"), "failed on {s}");
    }
    for s in ["COMMIT AND CHAIN", "COMMIT WORK AND CHAIN", "COMMIT TRANSACTION AND CHAIN", "END AND CHAIN"] {
        assert_eq!(transaction_control(s), Some("commit_chain"), "failed on {s}");
    }
    for s in ["ROLLBACK", "ROLLBACK WORK", "ROLLBACK TRANSACTION", "ROLLBACK AND NO CHAIN", "ABORT", "ABORT WORK", "ABORT TRANSACTION AND NO CHAIN"] {
        assert_eq!(transaction_control(s), Some("rollback"), "failed on {s}");
    }
    for s in ["ROLLBACK AND CHAIN", "ROLLBACK WORK AND CHAIN", "ABORT AND CHAIN", "ABORT TRANSACTION AND CHAIN"] {
        assert_eq!(transaction_control(s), Some("rollback_chain"), "failed on {s}");
    }
    for s in [
        "ROLLBACK TO sp",
        "ROLLBACK WORK TO SAVEPOINT sp",
        "COMMIT PREPARED 'tx1'",
        "ROLLBACK PREPARED 'tx1'",
        "BEGIN; SELECT 1",
    ] {
        assert_eq!(transaction_control(s), None, "must not match {s}");
    }
}

#[test]
fn prop_pg_bytea_hex_and_escape_exact_roundtrip() {
    let mut rng = Rng(0x9057_0002);
    for _ in 0..200 {
        let len = rng.range(256);
        let raw: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        let hex_lower: String =
            format!("\\x{}", raw.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let hex_upper: String =
            format!("\\x{}", raw.iter().map(|b| format!("{b:02X}")).collect::<String>());
        assert_eq!(decode_pg_bytea(&hex_lower), raw);
        assert_eq!(decode_pg_bytea(&hex_upper), raw);

        let mut esc = String::with_capacity(len * 4);
        for &b in &raw {
            if b == b'\\' {
                esc.push_str("\\\\");
            } else if (0x20..=0x7e).contains(&b) {
                esc.push(b as char);
            } else {
                esc.push_str(&format!("\\{b:03o}"));
            }
        }
        assert_eq!(decode_pg_bytea(&esc), raw);
    }
}

#[test]
fn prop_pg_text_decoding_and_non_finite_floats() {
    let mut rng = Rng(0x9057_0003);
    assert_eq!(decode_pg_text(None, "int4"), Value::Null);
    assert_eq!(decode_pg_text(Some("t"), "bool"), Value::Bool(true));
    assert_eq!(decode_pg_text(Some("f"), "bool"), Value::Bool(false));
    for _ in 0..100 {
        let n = rng.next_u64() as i64;
        assert_eq!(decode_pg_text(Some(&n.to_string()), "int8"), Value::Int(n));
    }
    for s in ["NaN", "Infinity", "-Infinity"] {
        let v = decode_pg_text(Some(s), "float8");
        assert_eq!(v, Value::Text(s.into()));
    }
    assert_eq!(
        decode_pg_text(Some("\\xdeadbeef"), "bytea"),
        Value::Bytes(vec![0xde, 0xad, 0xbe, 0xef])
    );
}

#[test]
fn prop_pg_binary_decoding_types() {
    assert_eq!(decode_pg_binary(&Type::BOOL, &[1]), Value::Bool(true));
    assert_eq!(decode_pg_binary(&Type::BOOL, &[0]), Value::Bool(false));
    assert_eq!(decode_pg_binary(&Type::INT2, &(-42i16).to_be_bytes()), Value::Int(-42));
    assert_eq!(decode_pg_binary(&Type::INT4, &123456i32.to_be_bytes()), Value::Int(123456));
    assert_eq!(decode_pg_binary(&Type::INT8, &(-9_000_000_000i64).to_be_bytes()), Value::Int(-9_000_000_000));
    assert_eq!(decode_pg_binary(&Type::OID, &16384u32.to_be_bytes()), Value::Int(16384));
    assert_eq!(decode_pg_binary(&Type::FLOAT4, &1.5f32.to_be_bytes()), Value::Float(1.5));
    assert_eq!(decode_pg_binary(&Type::FLOAT8, &f64::NAN.to_be_bytes()), Value::Text("NaN".into()));
    assert_eq!(decode_pg_binary(&Type::FLOAT8, &f64::INFINITY.to_be_bytes()), Value::Text("Infinity".into()));
    assert_eq!(decode_pg_binary(&Type::FLOAT8, &f64::NEG_INFINITY.to_be_bytes()), Value::Text("-Infinity".into()));
    assert_eq!(decode_pg_binary(&Type::BYTEA, &[0xde, 0xad]), Value::Bytes(vec![0xde, 0xad]));
    assert_eq!(decode_pg_binary(&Type::JSONB, b"\x01{\"a\":1}"), Value::Text("{\"a\":1}".into()));

    // UUID
    let uuid_bytes = [
        0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00,
    ];
    assert_eq!(
        decode_pg_binary(&Type::UUID, &uuid_bytes),
        Value::Text("550e8400-e29b-41d4-a716-446655440000".into())
    );

    // NUMERIC: 123456.78, -0.000005, 0.00, NaN, Infinity, -Infinity
    let mut num_123456_78 = Vec::new();
    for v in [3u16, 1u16, 0x0000u16, 2u16, 12u16, 3456u16, 7800u16] {
        num_123456_78.extend_from_slice(&v.to_be_bytes());
    }
    assert_eq!(decode_pg_binary(&Type::NUMERIC, &num_123456_78), Value::Text("123456.78".into()));

    let mut num_neg_small = Vec::new();
    num_neg_small.extend_from_slice(&1u16.to_be_bytes());
    num_neg_small.extend_from_slice(&(-2i16).to_be_bytes());
    num_neg_small.extend_from_slice(&0x4000u16.to_be_bytes());
    num_neg_small.extend_from_slice(&6u16.to_be_bytes());
    num_neg_small.extend_from_slice(&500u16.to_be_bytes());
    assert_eq!(decode_pg_binary(&Type::NUMERIC, &num_neg_small), Value::Text("-0.000005".into()));

    let mut num_zero = Vec::new();
    for v in [0u16, 0u16, 0x0000u16, 2u16] {
        num_zero.extend_from_slice(&v.to_be_bytes());
    }
    assert_eq!(decode_pg_binary(&Type::NUMERIC, &num_zero), Value::Text("0.00".into()));

    let mut num_nan = Vec::new();
    for v in [0u16, 0u16, 0xC000u16, 0u16] {
        num_nan.extend_from_slice(&v.to_be_bytes());
    }
    assert_eq!(decode_pg_binary(&Type::NUMERIC, &num_nan), Value::Text("NaN".into()));

    // DATE: 2000-01-01 (0), 1970-01-01 (-10957), infinity, -infinity
    assert_eq!(decode_pg_binary(&Type::DATE, &0i32.to_be_bytes()), Value::Text("2000-01-01".into()));
    assert_eq!(decode_pg_binary(&Type::DATE, &(-10957i32).to_be_bytes()), Value::Text("1970-01-01".into()));
    assert_eq!(decode_pg_binary(&Type::DATE, &i32::MAX.to_be_bytes()), Value::Text("infinity".into()));
    assert_eq!(decode_pg_binary(&Type::DATE, &i32::MIN.to_be_bytes()), Value::Text("-infinity".into()));

    // TIMESTAMP / TIMESTAMPTZ / TIMETZ
    assert_eq!(
        decode_pg_binary(&Type::TIMESTAMP, &0i64.to_be_bytes()),
        Value::Text("2000-01-01 00:00:00".into())
    );
    assert_eq!(
        decode_pg_binary(&Type::TIMESTAMPTZ, &1_500_000i64.to_be_bytes()),
        Value::Text("2000-01-01 00:00:01.5+00".into())
    );
    let mut timetz = Vec::new();
    timetz.extend_from_slice(&(3600 * 1_000_000i64).to_be_bytes()); // 01:00:00
    timetz.extend_from_slice(&(-8 * 3600i32).to_be_bytes()); // UTC+08:00
    assert_eq!(decode_pg_binary(&Type::TIMETZ, &timetz), Value::Text("01:00:00+08:00".into()));

    // INET (IPv4 10.0.0.1/24)
    assert_eq!(
        decode_pg_binary(&Type::INET, &[2, 24, 0, 4, 10, 0, 0, 1]),
        Value::Text("10.0.0.1/24".into())
    );

    // INT4[] = {1,NULL,3}
    let mut arr = Vec::new();
    arr.extend_from_slice(&1i32.to_be_bytes()); // ndim
    arr.extend_from_slice(&1i32.to_be_bytes()); // has_null
    arr.extend_from_slice(&23u32.to_be_bytes()); // int4 oid
    arr.extend_from_slice(&3i32.to_be_bytes()); // dim_len
    arr.extend_from_slice(&1i32.to_be_bytes()); // lower_bound
    arr.extend_from_slice(&4i32.to_be_bytes());
    arr.extend_from_slice(&1i32.to_be_bytes());
    arr.extend_from_slice(&(-1i32).to_be_bytes());
    arr.extend_from_slice(&4i32.to_be_bytes());
    arr.extend_from_slice(&3i32.to_be_bytes());
    assert_eq!(decode_pg_binary(&Type::INT4_ARRAY, &arr), Value::Text("{1,NULL,3}".into()));
}

#[test]
fn prop_pg_strip_check_condition_preserves_inner_parens() {
    let mut rng = Rng(0x9057_0004);
    let cols = ["a", "b", "price", "qty", "status"];
    for _ in 0..100 {
        let c1 = *rng.pick(&cols);
        let c2 = *rng.pick(&cols);
        let inner = format!("({c1} > 0) AND ({c2} < 100)");
        let def = format!("CHECK ({inner})");
        assert_eq!(strip_check_condition(&def), inner, "must preserve balanced inner parens");
        assert_eq!(strip_check_condition(&inner), inner);
    }

    // Parens inside string literals, E'...', quoted identifiers, and dollar quotes!
    assert_eq!(
        strip_check_condition("CHECK ((note <> ')') AND (status <> '('))"),
        "(note <> ')') AND (status <> '(')"
    );
    assert_eq!(strip_check_condition("CHECK (label = 'a)b')"), "label = 'a)b'");
    assert_eq!(strip_check_condition("CHECK (E'a\\')b' <> col)"), "E'a\\')b' <> col");
    assert_eq!(strip_check_condition("CHECK (\"col)\" > 0)"), "\"col)\" > 0");
    assert_eq!(strip_check_condition("CHECK (body <> $q$a)b$q$)"), "body <> $q$a)b$q$");
    assert_eq!(strip_check_condition("(a = ')') AND (b = '(')"), "(a = ')') AND (b = '(')");
    assert_eq!(strip_check_condition("CHECK_FLAG > 0"), "CHECK_FLAG > 0");
}

#[test]
fn column_and_sequence_ddl_formatting() {
    // Generated STORED column (PG 12+) must NOT emit DEFAULT!
    assert_eq!(
        format_pg_column_default("", "s", Some("(price * qty)")),
        Some("GENERATED ALWAYS AS ((price * qty)) STORED".into())
    );
    assert_eq!(
        format_pg_column_ddl("total", "numeric", false, "", "s", Some("(price * qty)")),
        "  \"total\" numeric GENERATED ALWAYS AS ((price * qty)) STORED NOT NULL"
    );

    // Identity ALWAYS / BY DEFAULT
    assert_eq!(
        format_pg_column_default("a", "", None),
        Some("GENERATED ALWAYS AS IDENTITY".into())
    );
    assert_eq!(
        format_pg_column_ddl("id", "bigint", false, "a", "", None),
        "  \"id\" bigint GENERATED ALWAYS AS IDENTITY NOT NULL"
    );
    assert_eq!(
        format_pg_column_default("d", "", None),
        Some("GENERATED BY DEFAULT AS IDENTITY".into())
    );
    assert_eq!(
        format_pg_column_ddl("id", "integer", false, "d", "", None),
        "  \"id\" integer GENERATED BY DEFAULT AS IDENTITY NOT NULL"
    );

    // Regular column with default
    assert_eq!(
        format_pg_column_ddl("created_at", "timestamptz", true, "", "", Some("now()")),
        "  \"created_at\" timestamptz DEFAULT now()"
    );

    // Sequence DDL
    let seq_ddl = format_pg_sequence_ddl(
        "\"public\".\"orders_id_seq\"",
        Some("bigint"),
        10,
        1,
        9_223_372_036_854_775_807,
        5,
        true,
        20,
    );
    assert!(seq_ddl.contains("CREATE SEQUENCE \"public\".\"orders_id_seq\""));
    assert!(seq_ddl.contains("AS bigint"));
    assert!(seq_ddl.contains("START WITH 10"));
    assert!(seq_ddl.contains("INCREMENT BY 5"));
    assert!(seq_ddl.contains("CACHE 20"));
    assert!(seq_ddl.ends_with("CYCLE;"));
}

#[test]
fn rfc5929_channel_binding_hash_selects_digest_by_sig_alg_oid() {
    fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, body.len() as u8];
        out.extend_from_slice(body);
        out
    }
    fn synthetic_cert(oid: &[u8]) -> Vec<u8> {
        let tbs = wrap_tlv(0x30, &[0x02, 0x01, 0x01]);
        let sig_alg = wrap_tlv(0x30, &wrap_tlv(0x06, oid));
        let sig_val = wrap_tlv(0x03, &[0x00, 0xaa]);
        let mut body = Vec::new();
        body.extend_from_slice(&tbs);
        body.extend_from_slice(&sig_alg);
        body.extend_from_slice(&sig_val);
        wrap_tlv(0x30, &body)
    }

    // SHA-384 ECDSA -> SHA-384 (48 bytes)
    let cert_384 = synthetic_cert(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]);
    assert_eq!(tls_server_end_point_hash(&cert_384), Sha384::digest(&cert_384).to_vec());

    // SHA-512 RSA -> SHA-512 (64 bytes)
    let cert_512 = synthetic_cert(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]);
    assert_eq!(tls_server_end_point_hash(&cert_512), Sha512::digest(&cert_512).to_vec());

    // SHA-1 RSA (1.2.840.113549.1.1.5) -> RFC 5929 mandates SHA-256 (32 bytes)
    let cert_sha1 = synthetic_cert(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05]);
    assert_eq!(tls_server_end_point_hash(&cert_sha1), Sha256::digest(&cert_sha1).to_vec());

    // Non-X.509 bytes -> SHA-256 fallback
    assert_eq!(tls_server_end_point_hash(b"raw-der"), Sha256::digest(b"raw-der").to_vec());
}

#[test]
fn prop_pg_trigger_bitmask_index_parser_and_quote_ident() {
    let timings = [(2i16, "BEFORE"), (0i16, "AFTER"), (64i16, "INSTEAD OF")];
    for (t_bit, t_name) in timings {
        for mask in 1i16..16 {
            let mut tgtype = t_bit;
            let mut expected = Vec::new();
            if mask & 1 != 0 {
                tgtype |= 4;
                expected.push("INSERT");
            }
            if mask & 2 != 0 {
                tgtype |= 16;
                expected.push("UPDATE");
            }
            if mask & 4 != 0 {
                tgtype |= 8;
                expected.push("DELETE");
            }
            if mask & 8 != 0 {
                tgtype |= 32;
                expected.push("TRUNCATE");
            }
            let (got_t, got_e) = decode_pg_trigger_type(tgtype);
            assert_eq!(got_t, t_name);
            assert_eq!(got_e, expected.join(" OR "));
        }
    }

    let c1 = parse_pg_index_col("\"weird\"\"col\" DESC NULLS LAST");
    assert_eq!((c1.name.as_str(), c1.descending, c1.expression), ("weird\"col", true, false));
    let c2 = parse_pg_index_col("lower(email) ASC NULLS FIRST");
    assert_eq!((c2.name.as_str(), c2.descending, c2.expression), ("lower(email)", false, true));
    let c3 = parse_pg_index_col("created_at DESC");
    assert_eq!((c3.name.as_str(), c3.descending, c3.expression), ("created_at", true, false));

    let mut rng = Rng(0x9057_0005);
    for _ in 0..100 {
        let raw: String = (0..1 + rng.range(16))
            .map(|_| *rng.pick(&['a', '"', ' ', 'Z', '_']))
            .collect();
        let q = quote_ident(&raw);
        assert!(q.starts_with('"') && q.ends_with('"'));
        assert_eq!(q[1..q.len() - 1].replace("\"\"", "\""), raw);
    }
}
