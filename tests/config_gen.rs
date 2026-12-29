//! Round trip of the generate-config YAML: a YAML parser must read back
//! exactly the values that went in, for every subject in
//! `tests/fixtures/subjects/*.txt` and for values YAML would otherwise read
//! as something else.

use std::fs;
use std::path::Path;

use sap_http_session_initializer::config_gen::{
    ConnectionEntry, ContextEntry, SapcliConfig, UserEntry, to_yaml,
};
use yaml_rust2::{Yaml, YamlLoader};

const SPECIAL: &[&str] = &[
    "yes",
    "no",
    "on",
    "off",
    "y",
    "~",
    "null",
    "true",
    "001",
    "010",
    "0o10",
    "123",
    "1e3",
    ".inf",
    "it's",
    "''",
    "#x",
    "x #y",
    "a: b",
    "- a",
    "? a",
    "*x",
    "&x",
    "!x",
    "%x",
    "@x",
    "`x",
    "|x",
    ">x",
    "\"x\"",
    "{a: b}",
    "[a]",
    "a, b",
    " padded ",
    r"C:\Program Files\sapcli\sap-http-session-initializer.exe",
    r"\\server\share\x",
    "CN=Jakub Filák, O=Filosofové",
    "CN=Jakub \u{1F600}",
];

fn subjects() -> Vec<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/subjects");
    let mut subjects: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "txt"))
        .map(|path| {
            fs::read_to_string(&path)
                .unwrap()
                .trim_end_matches(['\r', '\n'])
                .to_string()
        })
        .collect();
    subjects.sort();
    assert!(
        subjects.len() >= 9,
        "only {} subjects in {}",
        subjects.len(),
        dir.display()
    );
    subjects
}

fn config(value: &str) -> SapcliConfig {
    SapcliConfig {
        connection: Some(ConnectionEntry {
            name: format!("{value}-connection"),
            ashost: value.to_string(),
            client: value.to_string(),
            port: 50001,
            ssl_server_cert: Some(value.to_string()),
            ssl_verify: false,
        }),
        user: UserEntry {
            name: value.to_string(),
            command: value.to_string(),
            cert_subject: Some(value.to_string()),
            nss_db: Some(format!("sql:{value}")),
            nss_password_file: Some(value.to_string()),
        },
        context: Some(ContextEntry {
            name: format!("ctx {value}"),
            connection: format!("{value}-connection"),
            user: value.to_string(),
            connection_is_existing: false,
        }),
    }
}

fn keys(map: &Yaml) -> Vec<&str> {
    map.as_hash()
        .unwrap_or_else(|| panic!("not a mapping: {map:?}"))
        .keys()
        .map(|key| {
            key.as_str()
                .unwrap_or_else(|| panic!("not a string: {key:?}"))
        })
        .collect()
}

fn string<'a>(yaml: &'a Yaml, what: &str) -> &'a str {
    yaml.as_str()
        .unwrap_or_else(|| panic!("{what} is not a string: {yaml:?}"))
}

#[test]
fn every_value_reads_back_unchanged() {
    let mut values: Vec<String> = SPECIAL.iter().map(|s| s.to_string()).collect();
    values.extend(subjects());
    for value in &values {
        let yaml = to_yaml(&config(value), "0.0.6");
        let docs =
            YamlLoader::load_from_str(&yaml).unwrap_or_else(|e| panic!("{value:?}: {e}\n{yaml}"));
        assert_eq!(docs.len(), 1, "{yaml}");
        let doc = &docs[0];
        assert_eq!(keys(doc), ["connections", "users", "contexts"], "{yaml}");

        let connection_name = format!("{value}-connection");
        assert_eq!(keys(&doc["connections"]), [connection_name.as_str()]);
        let conn = &doc["connections"][connection_name.as_str()];
        assert_eq!(
            keys(conn),
            [
                "ashost",
                "client",
                "port",
                "ssl",
                "ssl_server_cert",
                "ssl_verify"
            ]
        );
        for key in ["ashost", "client", "ssl_server_cert"] {
            assert_eq!(string(&conn[key], key), value, "{yaml}");
        }
        assert_eq!(conn["port"].as_i64(), Some(50001));
        assert_eq!(conn["ssl"].as_bool(), Some(true));
        assert_eq!(conn["ssl_verify"].as_bool(), Some(false));

        assert_eq!(keys(&doc["users"]), [value.as_str()], "{yaml}");
        let plugin = &doc["users"][value.as_str()]["auth_plugin"];
        assert_eq!(string(&plugin["command"], "command"), value);
        let params = &plugin["parameters"];
        assert_eq!(
            keys(params),
            ["cert_subject", "nss_db", "nss_password_file"]
        );
        assert_eq!(string(&params["cert_subject"], "cert_subject"), value);
        assert_eq!(string(&params["nss_db"], "nss_db"), format!("sql:{value}"));
        assert_eq!(
            string(&params["nss_password_file"], "nss_password_file"),
            value
        );

        let context_name = format!("ctx {value}");
        assert_eq!(keys(&doc["contexts"]), [context_name.as_str()]);
        let ctx = &doc["contexts"][context_name.as_str()];
        assert_eq!(string(&ctx["connection"], "connection"), connection_name);
        assert_eq!(string(&ctx["user"], "user"), value);
    }
}
