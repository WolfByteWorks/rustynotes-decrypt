//! The rndecrypt command line, and the age plugin protocol when the age tool runs it as age-plugin-rustynotes.
use crate::{keys, mlkem, VERSION};
use age::armor::{ArmoredWriter, Format};
use age::secrecy::{ExposeSecret, SecretString};
use age::{Encryptor, Recipient};
use age_core::format::{FileKey, Stanza};
use age_plugin::{identity, recipient, run_state_machine, Callbacks, PluginHandler};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};

fn usage() -> String {
    format!("RustyNotes+ Decrypt {VERSION}
The free tool for RustyNotes+ encrypted files, by WolfByte.Works. https://rustynotes.net
Source (MIT or Apache-2.0): https://github.com/WolfByteWorks/rustynotes-decrypt

Usage:
  rndecrypt decrypt -i KEYFILE [-o OUTPUT] [INPUT]
  rndecrypt encrypt -r PUBLIC_KEY [-a] [-o OUTPUT] [INPUT]
  rndecrypt keygen [-o KEYFILE]
  rndecrypt --version

KEYFILE holds key lines (AGE-PLUGIN-RUSTYNOTES-1..., AGE-SECRET-KEY-PQ-1..., AGE-SECRET-KEY-1...),
or is a RustyNotes+ key backup: then the backup password is asked for, or read from
the RUSTYNOTES_BACKUP_PASSWORD environment variable.
PUBLIC_KEY is age1rustynotes1... (full post-quantum), age1pq1... (hybrid) or age1... (standard).
INPUT and OUTPUT default to standard input and output. -a writes ASCII armor.
keygen makes a full post-quantum key pair.

The same program ships as age-plugin-rustynotes. With that file on the PATH,
the age tool (1.1 or later) opens full post-quantum files too:
  age -d -i KEYFILE file.age")
}

/// Runs the program; both binaries call this.
pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(sm) = args.iter().find_map(|a| a.strip_prefix("--age-plugin=")) {
        if let Err(e) = run_state_machine(sm, Handler) {
            eprintln!("rndecrypt: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(e) = run(&args) {
        eprintln!("rndecrypt: {e}");
        std::process::exit(1);
    }
}

/// The value after `flag`, and the arguments that are left.
fn take(args: &mut Vec<String>, flag: &str) -> Result<Option<String>, String> {
    let Some(i) = args.iter().position(|a| a == flag) else { return Ok(None) };
    if i + 1 >= args.len() {
        return Err(format!("{flag} needs a value"));
    }
    let v = args.remove(i + 1);
    args.remove(i);
    Ok(Some(v))
}

pub fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else { return Err(usage()) };
    let mut rest = rest.to_vec();
    let out = take(&mut rest, "-o")?;
    match cmd.as_str() {
        "keygen" => {
            let id = mlkem::Identity::generate();
            let text = age::secrecy::zeroize::Zeroizing::new(format!("# public key: {}\n{}\n", id.to_public(), id.to_string().expose_secret()));
            if let Some(p) = &out {
                write_new_secret(p, text.as_bytes())?;
                eprintln!("Public key: {}", id.to_public());
            } else {
                print!("{}", *text);
            }
            Ok(())
        }
        "encrypt" => {
            let r = take(&mut rest, "-r")?.ok_or("encrypt needs -r RECIPIENT")?;
            let armor = rest.iter().position(|a| a == "-a").map(|i| rest.remove(i)).is_some();
            let recipient = parse_recipient(&r)?;
            let plain = read_input(rest.first())?;
            let enc = Encryptor::with_recipients(std::iter::once(&*recipient)).map_err(|e| e.to_string())?;
            let mut ct = vec![];
            let fmt = if armor { Format::AsciiArmor } else { Format::Binary };
            let mut w = enc.wrap_output(ArmoredWriter::wrap_output(&mut ct, fmt).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            w.write_all(&plain).and_then(|_| w.finish()).and_then(|a| a.finish()).map_err(|e| e.to_string())?;
            write_output(out.as_deref(), &ct)
        }
        "decrypt" => {
            let keyfile = take(&mut rest, "-i")?.ok_or("decrypt needs -i KEYFILE")?;
            let ids = load_keys(&keyfile)?;
            let ct = read_input(rest.first())?;
            write_output(out.as_deref(), &keys::decrypt(&ct, &ids)?)
        }
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        "-V" | "--version" | "version" => {
            println!("RustyNotes+ Decrypt {VERSION}");
            Ok(())
        }
        other => Err(format!("unknown command {other}\n\n{}", usage())),
    }
}

// Classic X25519 keys stay usable on purpose: they are the kind every age tool opens.
#[allow(deprecated)]
fn parse_recipient(s: &str) -> Result<Box<dyn Recipient>, String> {
    let bad = |e: &str| format!("not a valid public key: {e}");
    Ok(if s.starts_with(mlkem::RECIPIENT_HRP) {
        Box::new(s.parse::<mlkem::Recipient>().map_err(bad)?)
    } else if s.starts_with("age1pq1") {
        Box::new(s.parse::<age::pq::Recipient>().map_err(bad)?)
    } else {
        Box::new(s.parse::<age::x25519::Recipient>().map_err(bad)?)
    })
}

fn load_keys(path: &str) -> Result<Vec<Box<dyn age::Identity>>, String> {
    let bytes = age::secrecy::zeroize::Zeroizing::new(std::fs::read(path).map_err(|e| format!("{path}: {e}"))?);
    if keys::is_age(&bytes) {
        let pw = match std::env::var("RUSTYNOTES_BACKUP_PASSWORD") {
            Ok(p) => p,
            Err(_) => rpassword::prompt_password("Key backup password: ").map_err(|e| e.to_string())?,
        };
        return keys::restore(&bytes, SecretString::from(pw));
    }
    keys::parse(std::str::from_utf8(&bytes).map_err(|_| format!("{path} is not a key file"))?)
}

fn read_input(path: Option<&String>) -> Result<Vec<u8>, String> {
    let mut b = vec![];
    match path {
        Some(p) => b = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?,
        None => drop(io::stdin().read_to_end(&mut b).map_err(|e| e.to_string())?),
    }
    Ok(b)
}

fn write_output(path: Option<&str>, b: &[u8]) -> Result<(), String> {
    match path {
        Some(p) => std::fs::write(p, b).map_err(|e| format!("{p}: {e}")),
        None => io::stdout().write_all(b).map_err(|e| e.to_string()),
    }
}

/// A new key file, readable only by its owner where the system allows it; never over an existing file.
fn write_new_secret(path: &str, b: &[u8]) -> Result<(), String> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path).and_then(|mut f| f.write_all(b)).map_err(|e| format!("{path}: {e}"))
}

// ---------- the age plugin protocol ----------

struct Handler;

impl PluginHandler for Handler {
    type RecipientV1 = Wrap;
    type IdentityV1 = Unwrap;
    fn recipient_v1(self) -> io::Result<Wrap> {
        Ok(Wrap(vec![]))
    }
    fn identity_v1(self) -> io::Result<Unwrap> {
        Ok(Unwrap(vec![]))
    }
}

struct Wrap(Vec<mlkem::Recipient>);

impl recipient::RecipientPluginV1 for Wrap {
    fn add_recipient(&mut self, index: usize, plugin_name: &str, bytes: &[u8]) -> Result<(), recipient::Error> {
        let r = (plugin_name == mlkem::PLUGIN_NAME).then(|| mlkem::Recipient::from_bytes(bytes).ok()).flatten();
        let r = r.ok_or_else(|| recipient::Error::Recipient { index, message: "not a RustyNotes+ public key".into() })?;
        self.0.push(r);
        Ok(())
    }
    fn add_identity(&mut self, index: usize, plugin_name: &str, bytes: &[u8]) -> Result<(), recipient::Error> {
        let id = (plugin_name == mlkem::PLUGIN_NAME).then(|| mlkem::Identity::from_bytes(bytes).ok()).flatten();
        let id = id.ok_or_else(|| recipient::Error::Identity { index, message: "not a RustyNotes+ key".into() })?;
        self.0.push(id.to_public());
        Ok(())
    }
    fn labels(&mut self) -> HashSet<String> {
        mlkem::labels()
    }
    fn wrap_file_keys(&mut self, file_keys: Vec<FileKey>, _: impl Callbacks<recipient::Error>) -> io::Result<Result<Vec<Vec<Stanza>>, Vec<recipient::Error>>> {
        Ok(Ok(file_keys.iter().map(|k| self.0.iter().map(|r| r.wrap(k)).collect()).collect()))
    }
}

struct Unwrap(Vec<mlkem::Identity>);

impl identity::IdentityPluginV1 for Unwrap {
    fn add_identity(&mut self, index: usize, plugin_name: &str, bytes: &[u8]) -> Result<(), identity::Error> {
        let id = (plugin_name == mlkem::PLUGIN_NAME).then(|| mlkem::Identity::from_bytes(bytes).ok()).flatten();
        self.0.push(id.ok_or_else(|| identity::Error::Identity { index, message: "not a RustyNotes+ key".into() })?);
        Ok(())
    }
    fn unwrap_file_keys(&mut self, files: Vec<Vec<Stanza>>, _: impl Callbacks<identity::Error>) -> io::Result<HashMap<usize, Result<FileKey, Vec<identity::Error>>>> {
        let mut out = HashMap::new();
        'files: for (file_index, stanzas) in files.iter().enumerate() {
            for (stanza_index, s) in stanzas.iter().enumerate() {
                for id in &self.0 {
                    match id.unwrap(s) {
                        Some(Ok(k)) => {
                            out.insert(file_index, Ok(k));
                            continue 'files;
                        }
                        Some(Err(_)) => {
                            out.insert(file_index, Err(vec![identity::Error::Stanza { file_index, stanza_index, message: "invalid mlkem1024 stanza".into() }]));
                            continue 'files;
                        }
                        None => {}
                    }
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;

    #[test]
    fn plugin_wraps_and_unwraps() {
        use identity::IdentityPluginV1;
        use recipient::RecipientPluginV1;
        let id = mlkem::Identity::generate();
        let pk = id.to_public().to_string();
        let bytes = |s: &str| age_core::primitives::bech32_decode(s, |_| (), |_| Ok(()), |_, b| Ok::<Vec<u8>, ()>(b.collect())).unwrap();
        let data = bytes(&pk);
        let mut w = Wrap(vec![]);
        assert!(w.add_recipient(0, "rustynotes", &data).is_ok());
        assert!(w.add_recipient(1, "other", &data).is_err());
        let key = FileKey::init_with_mut(|k| k.copy_from_slice(&[9; 16]));
        let stanzas = w.0.iter().map(|r| r.wrap(&key)).collect::<Vec<_>>();
        let sk = id.to_string();
        let sk_data = bytes(sk.expose_secret());
        let mut u = Unwrap(vec![]);
        assert!(u.add_identity(0, "rustynotes", &sk_data).is_ok());
        let got = u.0[0].unwrap(&stanzas[0]).unwrap().unwrap();
        assert_eq!(got.expose_secret(), key.expose_secret());
    }

    #[test]
    #[allow(deprecated)]
    fn cli_round_trips_every_kind() {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n).to_string_lossy().into_owned();
        let (x, h, m) = (age::x25519::Identity::generate(), age::pq::Identity::generate(), mlkem::Identity::generate());
        let text = format!("{}\n{}\n{}\n", x.to_string().expose_secret(), h.to_string().expose_secret(), m.to_string().expose_secret());
        std::fs::write(p("keys.txt"), text).unwrap();
        std::fs::write(p("plain.txt"), b"hello").unwrap();
        for r in [x.to_public().to_string(), h.to_public().to_string(), m.to_public().to_string()] {
            let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
            run(&s(&["encrypt", "-r", &r, "-o", &p("c.age"), &p("plain.txt")])).unwrap();
            run(&s(&["decrypt", "-i", &p("keys.txt"), "-o", &p("back.txt"), &p("c.age")])).unwrap();
            assert_eq!(std::fs::read(p("back.txt")).unwrap(), b"hello", "{r}");
        }
        // keygen never overwrites
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        run(&s(&["keygen", "-o", &p("k2.txt")])).unwrap();
        assert!(run(&s(&["keygen", "-o", &p("k2.txt")])).is_err());
        assert!(std::fs::read_to_string(p("k2.txt")).unwrap().contains("AGE-PLUGIN-RUSTYNOTES-1"));
    }
}
