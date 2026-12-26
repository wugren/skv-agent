mod support;

#[cfg(windows)]
use support::win;
use support::{config, endpoint, parse, token};

#[test]
fn unit_t001_connect_parameters() {
    support::isolated("unit_t001_connect_parameters", || {
        let key = token();
        let url = "https://skv.example.invalid";
        let base = ["--server-url", url, "--auth-key", key.as_str()];
        for args in [
            &base[..],
            &["--server-url", url, "--auth-key-env", "SKV_TEST_068_TOKEN"],
            &["--server-url", url, "--auth-key-stdin"],
        ] {
            let cfg = parse(args).unwrap();
            assert_eq!(cfg.server_url.as_str(), "https://skv.example.invalid/");
            assert!(cfg.auth_key.as_str() == key);
            assert_eq!((cfg.connect_timeout_ms, cfg.request_timeout_ms), (5_000, 15_000));
            assert!(cfg.socket_path.is_none());
            let default = endpoint::name(&cfg).unwrap();
            #[cfg(unix)]
            assert_eq!(std::path::Path::new(&default),
                std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap())
                    .join("skv-shim/agent.sock"));
            #[cfg(windows)]
            assert!(default == format!(r"\\.\pipe\skv-{}", win::current_user_sid().unwrap().text));
        }
        for url in ["http://127.0.0.1:8080", "http://localhost", "http://[::1]"] {
            assert!(parse(&["--server-url", url, "--auth-key", &key]).is_ok());
        }
        for url in ["", "http://skv.example.invalid", "ftp://localhost", "https://user:x@localhost",
                    "https://localhost/?query", "https://localhost/#fragment"] {
            assert!(parse(&["--server-url", url, "--auth-key", &key]).is_err());
        }
        for option in ["--connect-timeout-ms", "--request-timeout-ms"] {
            for limit in ["1", "3600000"] {
                let cfg = parse(&[&base[..], &[option, limit]].concat()).unwrap();
                let actual = if option == "--connect-timeout-ms" {
                    cfg.connect_timeout_ms
                } else {
                    cfg.request_timeout_ms
                };
                assert_eq!(actual, limit.parse::<u64>().unwrap());
            }
            for invalid in ["0", "3600001", "-1", "1.5"] {
                assert!(parse(&[&base[..], &[option, invalid]].concat()).is_err());
            }
        }
        assert!(parse(&["--server-url", url]).is_err());
        assert!(parse(&["--auth-key", &key]).is_err());
        assert!(parse(&["--server-url", url, "--auth-key-env", "SKV_TEST_068_MISSING"]).is_err());
        assert!(parse(&[&base[..], &["--auth-key-stdin"]].concat()).is_err());
        assert!(parse(&[&base[..], &["--socket-path", "relative.sock"]].concat()).is_err());
        for invalid in ["", "bad", &format!("Bearer {key}"), &format!("{key} ")] {
            let error = parse(&["--server-url", url, "--auth-key", invalid]).unwrap_err();
            assert!(!error.contains(&key));
        }
    });
}

#[test]
fn unit_quoted_auth_key() {
    use support::connection;

    let key = token();
    let original = format!(
        "server_url: https://example.invalid/\nauth_key: >-\n  {key}\n\
         connect_timeout_ms: 5000\nrequest_timeout_ms: 15000\npageant:\n  enabled: false\n"
    );
    let cfg = config::parse(original.as_bytes()).unwrap();
    assert!(connection::fingerprint_bytes(&cfg).unwrap().as_slice() == original.as_bytes());
    let saved = connection::encode(Some(&cfg), false).unwrap();
    let expected = format!("auth_key: \"{key}\"");
    assert!(std::str::from_utf8(&saved).unwrap().lines().any(|line| line == expected));
    let parsed = config::parse(&saved).unwrap();
    assert!(parsed.auth_key.as_str() == key);
    assert!(connection::fingerprint_bytes(&parsed).unwrap().as_slice() == original.as_bytes());
}

#[test]
fn unit_unified_yaml() {
    use support::connection;

    let key = token();
    let url = "https://skv.example.invalid/a:b";
    let mut cfg = parse(&["--server-url", url, "--auth-key", &key]).unwrap();
    cfg.socket_path = Some(r"\\.\pipe\测试 #1: 'quoted'".into());
    let bytes = connection::encode(Some(&cfg), true).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.lines().any(|line| line.starts_with("server_url: ")));
    assert!(text.contains("\npageant:\n  enabled: true"));
    let settings = config::parse_settings(&bytes).unwrap();
    assert!(settings.pageant_enabled);
    let parsed = settings.connection.unwrap();
    assert_eq!(parsed.socket_path, cfg.socket_path);
    assert_eq!(parsed.server_url, cfg.server_url);
    assert!(parsed.auth_key.as_str() == key);

    let base = format!("server_url: {url}\nauth_key: {key}\n");
    assert!(!config::parse_settings(base.as_bytes()).unwrap().pageant_enabled);
    let only = connection::encode(None, true).unwrap();
    let pending = config::parse_settings(&only).unwrap();
    assert!(pending.pageant_enabled && pending.connection.is_none());
    assert!(config::parse(&only).is_err());
    for invalid in ["true", "\n  enabled: 'true'", "\n  enabled: 1", "\n  other: true", "["] {
        let input = format!("{base}pageant: {invalid}\n");
        let error = config::parse_settings(input.as_bytes()).err().unwrap();
        assert!(!error.0.contains(&key));
    }
}
