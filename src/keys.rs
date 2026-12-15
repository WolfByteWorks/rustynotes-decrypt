//! Key files: the key lines RustyNotes+ writes, or its password-locked key backup.
use crate::mlkem;
use age::armor::ArmoredReader;
use age::secrecy::zeroize::Zeroizing;
use age::secrecy::SecretString;
use age::{pq, scrypt, x25519, Decryptor, Identity};
use std::io::Read;

/// A file in the age format, binary or ASCII armored.
pub fn is_age(b: &[u8]) -> bool {
    b.starts_with(b"age-encryption.org/v1\n") || b.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
}

const BAD: &str = "A key in the key file is not valid.";

/// Every key in `text`, one per line; other lines (comments, public keys) are skipped.
// Classic X25519 keys stay usable on purpose: they are the kind every age tool opens.
#[allow(deprecated)]
pub fn parse(text: &str) -> Result<Vec<Box<dyn Identity>>, String> {
    let mut ids: Vec<Box<dyn Identity>> = vec![];
    for l in text.lines().map(str::trim) {
        if l.starts_with("AGE-SECRET-KEY-PQ-") {
            ids.push(Box::new(l.parse::<pq::Identity>().map_err(|_| BAD)?));
        } else if l.starts_with("AGE-SECRET-KEY-1") {
            ids.push(Box::new(l.parse::<x25519::Identity>().map_err(|_| BAD)?));
        } else if l.starts_with(mlkem::IDENTITY_HRP) {
            ids.push(Box::new(l.parse::<mlkem::Identity>().map_err(|_| BAD)?));
        } else if l.to_ascii_uppercase().starts_with("AGE-") {
            // Never skip a key silently: the file it opens would look damaged.
            return Err("The key file holds a kind of key this version of RustyNotes+ Decrypt does not know.".into());
        }
    }
    if ids.is_empty() {
        return Err("The key file holds no keys.".into());
    }
    Ok(ids)
}

/// The keys in a RustyNotes+ key backup.
pub fn restore(backup: &[u8], password: SecretString) -> Result<Vec<Box<dyn Identity>>, String> {
    let mut id = scrypt::Identity::new(password);
    // Each step doubles the memory a file can ask for before the password is checked: 20 is 1 GB. RustyNotes+ writes 18.
    id.set_max_work_factor(20);
    let plain = Zeroizing::new(open(backup, &[Box::new(id)])?);
    parse(std::str::from_utf8(&plain).map_err(|_| "This is not a RustyNotes+ key backup.")?)
}

/// Opens a file locked with keys.
pub fn decrypt(ct: &[u8], ids: &[Box<dyn Identity>]) -> Result<Vec<u8>, String> {
    if Decryptor::new(ArmoredReader::new(ct)).map_err(friendly)?.is_scrypt() {
        return Err("This file is locked with a password, not a key. Open it with: age -d FILE".into());
    }
    open(ct, ids)
}

fn open(ct: &[u8], ids: &[Box<dyn Identity>]) -> Result<Vec<u8>, String> {
    let d = Decryptor::new(ArmoredReader::new(ct)).map_err(friendly)?;
    let mut r = d.decrypt(ids.iter().map(|i| i.as_ref())).map_err(friendly)?;
    let mut out = vec![];
    // The stream checks every chunk, so tampering or truncation fails here.
    r.read_to_end(&mut out).map_err(|_| "The file is damaged or incomplete.".to_string())?;
    Ok(out)
}

fn friendly(e: age::DecryptError) -> String {
    use age::DecryptError::*;
    match e {
        NoMatchingKeys => "None of these keys can open this file.".into(),
        DecryptionFailed | KeyDecryptionFailed => "Wrong password or key.".into(),
        InvalidHeader | InvalidMac | Io(_) => "The file is damaged or incomplete.".into(),
        ExcessiveWork { .. } => "This file asks for too much work to open; it may not be from RustyNotes+.".into(),
        e => format!("The file could not be opened: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;

    #[test]
    fn unknown_and_empty_key_files_are_refused() {
        assert!(parse("# nothing here\n").is_err());
        assert!(parse("AGE-PLUGIN-OTHER-1QQQ\n").is_err());
        assert!(parse("AGE-SECRET-KEY-1NOTAKEY\n").is_err());
    }

    #[test]
    fn backup_round_trips() {
        let id = mlkem::Identity::generate();
        let text = format!("# public key: {}\n{}\n", id.to_public(), id.to_string().expose_secret());
        let mut r = scrypt::Recipient::new(SecretString::from("pw".to_string()));
        r.set_work_factor(10);
        let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap();
        let mut backup = vec![];
        let mut w = enc.wrap_output(&mut backup).unwrap();
        std::io::Write::write_all(&mut w, text.as_bytes()).unwrap();
        w.finish().unwrap();
        assert!(is_age(&backup));
        assert_eq!(restore(&backup, SecretString::from("pw".to_string())).unwrap().len(), 1);
        assert_eq!(restore(&backup, SecretString::from("no".to_string())).err().unwrap(), "Wrong password or key.");
        // A password file is not opened by keys.
        assert!(decrypt(&backup, &parse(&text).unwrap()).unwrap_err().contains("password"));
    }
}
