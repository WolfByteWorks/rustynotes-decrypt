//! The Go age tool (v1.4.0) with age-plugin-rustynotes on its PATH, for every kind of key. Set AGE_BIN to
//! the folder holding age; skipped when it is not set.
#![allow(deprecated)]
use age::secrecy::ExposeSecret;
use rustynotes_decrypt::mlkem;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn exec(program: &Path, dir: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let plugin_dir = PathBuf::from(env!("CARGO_BIN_EXE_age-plugin-rustynotes")).parent().unwrap().to_path_buf();
    let path = std::env::join_paths([plugin_dir, dir.to_path_buf()].into_iter().chain(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()))).unwrap();
    let mut ch = Command::new(program).args(args).env("PATH", path).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    ch.stdin.take().unwrap().write_all(input).unwrap();
    let o = ch.wait_with_output().unwrap();
    assert!(o.status.success(), "{program:?} {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    o.stdout
}

#[test]
fn go_age_opens_every_kind() {
    let Some(dir) = std::env::var_os("AGE_BIN").map(PathBuf::from) else {
        eprintln!("AGE_BIN not set; skipping Go age interop");
        return;
    };
    let age = dir.join("age");
    let rn = PathBuf::from(env!("CARGO_BIN_EXE_rndecrypt"));
    let tmp = tempfile::tempdir().unwrap();
    let (x, h, m) = (age::x25519::Identity::generate(), age::pq::Identity::generate(), mlkem::Identity::generate());
    // One key file with all three kinds, as a RustyNotes+ key backup holds them.
    let keyfile = tmp.path().join("keys.txt");
    std::fs::write(&keyfile, format!("{}\n{}\n{}\n", x.to_string().expose_secret(), h.to_string().expose_secret(), m.to_string().expose_secret())).unwrap();
    let k = keyfile.to_str().unwrap();
    let text = "interop: héllo\r\n".repeat(500);
    for r in [x.to_public().to_string(), h.to_public().to_string(), m.to_public().to_string()] {
        // rndecrypt locks -> Go age opens.
        let ct = exec(&rn, &dir, &["encrypt", "-r", &r], text.as_bytes());
        assert_eq!(exec(&age, &dir, &["-d", "-i", k], &ct), text.as_bytes(), "{r}");
        // Go age locks -> rndecrypt opens.
        let ct = exec(&age, &dir, &["-e", "-r", &r], b"from go");
        assert_eq!(exec(&rn, &dir, &["decrypt", "-i", k], &ct), b"from go", "{r}");
    }
}
