# cryptree

Age-encrypted secret store organized as a file tree. Secrets are encrypted to a set of recipients defined per directory, making it safe to sync the tree via Nextcloud, Google Drive, or any file sync service.

Each machine holds its own private key. Secrets are encrypted with [age](https://age-encryption.org/) to all recipients listed in `.cryptree_recipients` files. No config file needed — the tool is fully convention-driven.

## Quick start

```bash
# Set up a secret tree and generate a keypair for this machine
mkdir -p ~/secrets
cryptree keygen --name laptop >> ~/secrets/.cryptree_recipients

# Encrypt a secret
echo -n "hunter2" | cryptree encrypt ~/secrets/db-password.yaml

# Decrypt it
cryptree decrypt ~/secrets/db-password.yaml

# Add a second machine's key and re-encrypt
echo "<second machine's public key>" >> ~/secrets/.cryptree_recipients
cryptree re-encrypt ~/secrets
```

## CLI

```
cryptree keygen [--name <label>] [--add-recipient] [--re-encrypt] [--allow-mixed]
cryptree encrypt <path> [--attr key=value ...] [--replace | --update] [--allow-mixed]
cryptree decrypt <path>
cryptree re-encrypt [--dry-run] [--force] [--allow-mixed] <path>...
```

## Tree structure

```
secrets/
├── .cryptree_recipients    # age public keys, one per line
├── db-password.yaml
├── api-token.yaml
└── work/
    ├── .cryptree_recipients  # overrides parent (replace semantics)
    └── deploy-key.yaml
```

`.cryptree_recipients` files are inherited recursively. A file in a subdirectory completely replaces the parent's recipient list for that subtree.

## File format

Secret files use YAML with an enforced `.yaml` extension:

```yaml
version: 1
recipients:
    - age1abc...
    - age1def...
attributes:
    env: production
    service: api
created: 2026-05-20T12:00:00Z
modified: 2026-05-20T12:00:00Z
payload: |
    YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBh...
```

## Keyring

Private keys are stored as standard age identity files in the platform data directory:

| Platform | Path |
|----------|------|
| Linux | `~/.local/share/cryptree/keys/` |
| macOS | `~/Library/Application Support/cryptree/keys/` |
| Windows | `%LOCALAPPDATA%\cryptree\keys\` |

Key files use `0600` permissions, the directory uses `0700`.

## Commands in detail

### keygen

Generates an age hybrid ML-KEM-768 + X25519 keypair and stores it in the keyring. Prints the `age1pq1…` public key to stdout. Existing classical X25519 keys still work.

- `--name <label>` — custom filename for the key, without directory separators (default: derived from public key)
- `--add-recipient` — append the public key to the nearest `.cryptree_recipients`
- `--re-encrypt` — re-encrypt all secrets in the tree with the updated recipient list

### encrypt

Reads raw bytes from stdin and writes an encrypted `.yaml` file. Resolves recipients by walking up to find the nearest `.cryptree_recipients`.

- Fails if the file already exists unless `--replace` or `--update` is given
- `--replace` — overwrites completely (fresh timestamps)
- `--update` — preserves `created` timestamp and merges attributes
- `--attr key=value` — set an attribute; `--attr key=` removes it

### decrypt

Decrypts a secret file and writes raw bytes to stdout. Loads all keys from the keyring and tries each one. Exit code 2 if no key matches.

### re-encrypt

Re-encrypts secrets whose stored recipients differ from the current `.cryptree_recipients`. Accepts any number of file or directory paths.

- `--dry-run` — list files that would change without modifying anything
- `--force` — re-encrypt unconditionally (useful for symmetric key rotation)

## Migrating classical keys to PQ

1. Upgrade cryptree on machines that write secrets. In the directory containing the relevant `.cryptree_recipients`, run `cryptree keygen --name laptop-pq --add-recipient`. Back up the new identity securely and **keep the old private key**: re-encryption needs an identity that can decrypt the existing files.
2. Remove your old **public** key from that list. Replace it in any other applicable `.cryptree_recipients` too; subdirectory lists override their parents. Leave other machines' recipients in place.
3. From the tree root, run `cryptree re-encrypt --dry-run .` to review the paths, then `cryptree re-encrypt .`. If any changed files still need both classical and hybrid recipients, use `cryptree re-encrypt --allow-mixed .` instead. For a staged rollout you can also keep both of your own keys during this step.
4. Verify decryption with the new identity alone before retiring the old one. After the last classical public key is removed, run `cryptree re-encrypt .` again; no `--force` is needed.

**A mixed file is not PQ-protected:** either identity can decrypt it independently. While a list is mixed, writing to it also requires `cryptree encrypt --allow-mixed` (or `--allow-mixed` with `keygen --re-encrypt`). Re-encryption only changes current files, not copies in backups or sync history. If an old copy might expose a still-valid password or token, rotate that secret as well.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error |
| 2 | Decryption failure (no matching private key) |

## Building

```bash
# With Nix
nix build

# With Go 1.27 or later
go build ./cmd/cryptree
```
