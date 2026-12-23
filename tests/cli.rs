//! Black-box CLI tests: run the compiled `yp` binary against local mocks.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_yp")).args(args).output().expect("failed to run yp binary")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Local HTTP server that answers every request with `body`.
fn mock_ip_server(body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(resp.as_bytes());
            });
        }
    });
    url
}

#[test]
fn help_prints_usage_and_exits_zero() {
    let out = run(&["--help"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Usage: yp [options]"), "{text}");
    assert!(text.contains("--diagnose"), "{text}");
}

#[test]
fn version_prints_crate_version() {
    let out = run(&["--version"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), env!("CARGO_PKG_VERSION"));
}

#[test]
fn completion_scripts_mention_yp() {
    let bash = run(&["--completion", "bash"]);
    assert!(bash.status.success());
    assert!(stdout(&bash).contains("complete -F _yp"), "{}", stdout(&bash));

    let zsh = run(&["--completion", "zsh"]);
    assert!(zsh.status.success());
    assert!(stdout(&zsh).contains("#compdef yp"), "{}", stdout(&zsh));

    let fish = run(&["--completion", "fish"]);
    assert!(fish.status.success());
    assert!(stdout(&fish).contains("complete -c yp "), "{}", stdout(&fish));
}

#[test]
fn unknown_argument_exits_one_with_usage() {
    let out = run(&["--bogus"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("Unknown argument '--bogus'."), "{err}");
    assert!(err.contains("Usage: yp"), "{err}");
}

#[test]
fn unknown_argument_in_json_mode_is_structured() {
    let out = run(&["--bogus", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("\"code\":\"ERR_GIP_USAGE\""), "{}", stderr(&out));
}

#[test]
fn fractional_ensure_exits_one() {
    let out = run(&["--ensure", "2.5"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("Invalid value for --ensure"), "{}", stderr(&out));
}

#[test]
fn custom_service_success_prints_ip() {
    let url = mock_ip_server("203.0.113.7");
    let out = run(&["--services", &url, "--only-custom-services", "--ensure", "1", "-t", "ipv4", "--timeout", "5000"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "203.0.113.7");
}

#[test]
fn custom_service_failure_in_json_mode_has_code_and_sources() {
    let out = run(&["--services", "http://127.0.0.1:1", "--only-custom-services", "--ensure", "1", "-t", "ipv4", "--timeout", "3000", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("\"code\":\"ERR_GIP_NO_VALID_IP\""), "{err}");
    assert!(err.contains("\"sources\""), "{err}");
    assert!(err.contains("\"ip\":null"), "{err}");
}

#[test]
fn diagnose_reports_custom_source() {
    let url = mock_ip_server("203.0.113.7");
    let out = run(&["--diagnose", "--services", &url, "--only-custom-services", "--ensure", "1", "-t", "ipv4", "--timeout", "5000"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("yp diagnose"), "{text}");
    assert!(text.contains("IPV4: 203.0.113.7 (1 source)"), "{text}");
    assert!(text.contains("1/1 sources answered"), "{text}");
}
