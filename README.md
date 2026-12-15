<p align="center"><img src="assets/rustynotes-256.png" width="128" alt="RustyNotes+ logo"></p>

# RustyNotes+ Decrypt

The free command-line tool for files encrypted with [RustyNotes+](https://rustynotes.net), by WolfByte.Works.
You never need the app to open your own files.

RustyNotes+ encrypted files are standard [age](https://age-encryption.org) files. Two of the three key types open with
the stock age tool. The third, full post-quantum (ML-KEM-1024), has no native recipient in age, so it opens with this
tool, on its own or as a plugin for age.

| Key type in RustyNotes+ | Public key starts with | Opens with |
|---|---|---|
| Standard age (X25519) | `age1` | any age tool, or `rndecrypt` |
| Post-Quantum Hybrid (X25519 + ML-KEM-768), the default | `age1pq1` | age 1.3 or later, or `rndecrypt` |
| Full Post-Quantum (ML-KEM-1024) | `age1rustynotes1` | `rndecrypt`, or age 1.1 or later with `age-plugin-rustynotes` on the PATH |

Files locked with a password are standard age password files: open them with `age -d FILE`.

## Download

Each RustyNotes+ release has a `RustyNotes+_Decrypt_<system>-<arch>_v<version>` archive for Windows, macOS and Linux
on the [downloads page](https://rustynotes.net/downloads). It holds two copies of the same program:

- `rndecrypt`: the one you run.
- `age-plugin-rustynotes`: the name the age tool looks for. Only needed if you use age itself.

## Use

```
rndecrypt decrypt -i KEYFILE [-o OUTPUT] [INPUT]
rndecrypt encrypt -r PUBLIC_KEY [-a] [-o OUTPUT] [INPUT]
rndecrypt keygen [-o KEYFILE]
rndecrypt --version
```

KEYFILE holds key lines (`AGE-PLUGIN-RUSTYNOTES-1…`, `AGE-SECRET-KEY-PQ-1…`, `AGE-SECRET-KEY-1…`), or is the key backup
RustyNotes+ makes under **Security > Back Up My Key**. For a backup, the backup password is asked for, or read from the
`RUSTYNOTES_BACKUP_PASSWORD` environment variable. INPUT and OUTPUT default to standard input and output.

Open a file with your key backup:

```
rndecrypt decrypt -i RustyNotes-key-backup.age -o notes.txt notes.txt.age
```

With age instead (put `age-plugin-rustynotes` in a folder on the PATH first):

```
age -d -i keys.txt -o notes.txt notes.txt.age
```

## Build from source

Needs current stable Rust (https://rustup.rs).

```
cargo build --release
cargo test
```

`target/release/rndecrypt` and `target/release/age-plugin-rustynotes` are the two programs. To also test against the
Go age tool (v1.4.0), set `AGE_BIN` to the folder that holds `age` before `cargo test`.

## How full post-quantum keys work

An `mlkem1024` stanza is built exactly like age's own `mlkem768x25519` one (HPKE base mode, HKDF-SHA256,
ChaCha20-Poly1305, info `rustynotes.net/mlkem1024`), with ML-KEM-1024 alone as the KEM. The code is in
[`src/mlkem.rs`](src/mlkem.rs); RustyNotes+ uses this same code.

## License

MIT or Apache-2.0, at your option. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
The RustyNotes+ name and logo belong to WolfByte.Works and are not covered by these licenses.
