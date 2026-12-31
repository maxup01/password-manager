# password-manager

A terminal password manager written in Rust. Entries are encrypted locally and
the vault is stored in `~/.password-manager/vault.redb`.

## How it works

A nickname and master password are turned into an X25519 identity:

```
nickname          -> SHA-256 -> salt
master password   -> Argon2id(salt) -> 32-byte seed
seed              -> HKDF-SHA256 -> X25519 static secret
```

Each login and password is sealed to that identity's public key with an
ephemeral X25519 key and XChaCha20-Poly1305. Nothing derived from the master
password is ever written to disk, so the only way to read an entry is to type
the same nickname and master password again. Entry names are stored in
plaintext, since the list has to render without unlocking anything.

## Install

```
python3 install.py
```

Builds in release mode, copies the binary to `~/.local/bin`, and adds that
directory to `PATH` in your shell rc if it is not there already. Re-run it after
changing the source. To run from the source tree without installing, use
`cargo run`.

## Usage

```
password-manager
```

Keys:

| Key               | Action                             |
| ----------------- | ---------------------------------- |
| `j` / `k`, arrows | Move selection                     |
| `a`               | Add an entry                       |
| `r` / `Enter`     | Reveal the selected entry          |
| `d`               | Delete the selected entry          |
| `Esc`             | Hide the revealed entry, then quit |
| `q`, `Ctrl-C`     | Quit                               |

Revealed credentials are held in memory only while their entry stays selected
and are zeroed when dropped.

## Tests

```
cargo test
```
