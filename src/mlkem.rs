//! Full post-quantum keys: ML-KEM-1024 alone, with no classic X25519 layer.
//!
//! The age format has no native recipient for this, so it is an age *plugin* recipient: keys look like
//! `age1rustynotes1…` and `AGE-PLUGIN-RUSTYNOTES-1…`, and the stanza is built exactly like age's own
//! `mlkem768x25519` one (HPKE base mode, HKDF-SHA256, ChaCha20-Poly1305), with ML-KEM-1024 as the KEM.
//! Files stay standard age files: the stock age tools open them when `age-plugin-rustynotes` (RustyNotes+ Decrypt under its plugin name) is on the PATH.
use age::{DecryptError, EncryptError};
use age_core::format::{FileKey, Stanza, FILE_KEY_BYTES};
use age_core::primitives::{bech32_decode, bech32_encode, hpke_open, hpke_seal};
use age_core::secrecy::{ExposeSecret, SecretString};
use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use hpke::{Deserializable, Kem as _, Serializable};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::collections::HashSet;
use std::fmt;
use zeroize::Zeroize;

type Kem = hpke::kem::MlKem1024;

/// The age plugin's name: the stock age tool runs `age-plugin-rustynotes`.
pub const PLUGIN_NAME: &str = "rustynotes";
pub const RECIPIENT_HRP: &str = "age1rustynotes";
pub const IDENTITY_HRP: &str = "AGE-PLUGIN-RUSTYNOTES-";
pub const STANZA_TAG: &str = "mlkem1024";
const SALT: &str = "rustynotes.net/mlkem1024";
const ENCRYPTED_FILE_KEY_BYTES: usize = FILE_KEY_BYTES + 16;

fn hrp(s: &str) -> bech32::Hrp {
    bech32::Hrp::parse_unchecked(s)
}

/// An age label: age refuses to mix these recipients with classic ones, as it does for its own hybrid keys.
pub fn labels() -> HashSet<String> {
    ["postquantum".to_string()].into_iter().collect()
}

#[derive(Clone)]
pub struct Identity(<Kem as hpke::Kem>::PrivateKey);

impl Identity {
    pub fn generate() -> Self {
        Self(Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng)).0)
    }

    /// From the bytes an age client hands the plugin, or a decoded identity string.
    pub fn from_bytes(b: &[u8]) -> Result<Self, &'static str> {
        <Kem as hpke::Kem>::PrivateKey::from_bytes(b).map(Self).map_err(|_| "invalid identity")
    }

    pub fn to_string(&self) -> SecretString {
        let mut sk = self.0.to_bytes();
        let mut encoded = bech32_encode(hrp(IDENTITY_HRP), &sk);
        let s = SecretString::from(encoded.to_uppercase());
        sk.zeroize();
        encoded.zeroize();
        s
    }

    pub fn to_public(&self) -> Recipient {
        Recipient(Kem::sk_to_pk(&self.0))
    }

    /// The file key from one stanza: None when the stanza is not this kind or not for this key.
    pub fn unwrap(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != STANZA_TAG {
            return None;
        }
        let enc = match &stanza.args[..] {
            [arg] => BASE64_STANDARD_NO_PAD
                .decode(arg)
                .ok()
                // Canonical encoding only, as age requires for its own stanzas.
                .filter(|b| BASE64_STANDARD_NO_PAD.encode(b) == *arg)
                .and_then(|b| <Kem as hpke::Kem>::EncappedKey::from_bytes(&b).ok()),
            _ => None,
        };
        let Some(enc) = enc.filter(|_| stanza.body.len() == ENCRYPTED_FILE_KEY_BYTES) else {
            return Some(Err(DecryptError::InvalidHeader));
        };
        match hpke_open::<Kem>(&enc, &self.0, SALT.as_bytes(), &stanza.body) {
            Err(hpke::HpkeError::DecapError) => Some(Err(DecryptError::InvalidHeader)),
            // A stanza for another key: not an error, another identity may open it.
            res => res.ok().map(|pt| Ok(FileKey::init_with_mut(|k| k.copy_from_slice(pt.expose_secret())))),
        }
    }
}

impl std::str::FromStr for Identity {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        bech32_decode(
            s,
            |_| "invalid Bech32 encoding",
            |h| (h.as_str() == IDENTITY_HRP).then_some(()).ok_or("incorrect HRP"),
            |_, bytes| {
                let mut b: Vec<u8> = bytes.collect();
                let id = Identity::from_bytes(&b);
                b.zeroize();
                id
            },
        )
    }
}

impl age::Identity for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        self.unwrap(stanza)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Recipient(<Kem as hpke::Kem>::PublicKey);

impl Recipient {
    pub fn from_bytes(b: &[u8]) -> Result<Self, &'static str> {
        <Kem as hpke::Kem>::PublicKey::from_bytes(b).map(Self).map_err(|_| "invalid recipient")
    }

    pub fn wrap(&self, file_key: &FileKey) -> Stanza {
        let (enc, body) = hpke_seal::<Kem, _>(&self.0, SALT.as_bytes(), file_key.expose_secret(), &mut UnwrapErr(SysRng));
        Stanza { tag: STANZA_TAG.to_owned(), args: vec![BASE64_STANDARD_NO_PAD.encode(enc.to_bytes())], body }
    }
}

impl std::str::FromStr for Recipient {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        bech32_decode(
            s,
            |_| "invalid Bech32 encoding",
            |h| (h.as_str() == RECIPIENT_HRP).then_some(()).ok_or("incorrect HRP"),
            |_, bytes| Recipient::from_bytes(&bytes.collect::<Vec<u8>>()),
        )
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&bech32_encode(hrp(RECIPIENT_HRP), &self.0.to_bytes()))
    }
}

impl age::Recipient for Recipient {
    fn wrap_file_key(&self, file_key: &FileKey) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        Ok((vec![self.wrap(file_key)], labels()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_round_trip() {
        let id = Identity::generate();
        let s = id.to_string();
        assert!(s.expose_secret().starts_with("AGE-PLUGIN-RUSTYNOTES-1"));
        let back: Identity = s.expose_secret().parse().unwrap();
        let r = id.to_public().to_string();
        assert!(r.starts_with("age1rustynotes1"));
        assert_eq!(back.to_public().to_string(), r);
        assert!(r.parse::<Recipient>().unwrap() == id.to_public());
        assert!("age1pq1abc".parse::<Recipient>().is_err());
    }

    fn copy(s: &Stanza) -> Stanza {
        Stanza { tag: s.tag.clone(), args: s.args.clone(), body: s.body.clone() }
    }

    #[test]
    fn wrap_unwrap_and_reject() {
        let id = Identity::generate();
        let key = FileKey::init_with_mut(|k| k.copy_from_slice(&[7; FILE_KEY_BYTES]));
        let st = id.to_public().wrap(&key);
        assert_eq!(st.tag, STANZA_TAG);
        let got = id.unwrap(&st).unwrap().unwrap();
        assert_eq!(got.expose_secret(), key.expose_secret());
        // Another key: no answer, so other identities get their turn.
        assert!(Identity::generate().unwrap(&st).is_none());
        // Tampered body or a bad argument: refused.
        let mut bad = copy(&st);
        bad.body[0] ^= 1;
        assert!(id.unwrap(&bad).is_none());
        let mut bad = copy(&st);
        bad.args[0].push('A');
        assert!(matches!(id.unwrap(&bad), Some(Err(DecryptError::InvalidHeader))));
        let other = Stanza { tag: "X25519".into(), ..st };
        assert!(id.unwrap(&other).is_none());
    }
}
