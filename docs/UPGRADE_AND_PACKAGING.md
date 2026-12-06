# AIOS Upgrade, Backup, and Packaging Guide

This guide covers fresh installation, Docker deployment, signed app manifests, online backups, v3/v4 → v4/v5 database migrations, and signed release verification.

## 1. Fresh Installation

### Python Package (`pip`)
Requires Python 3.12+:

```bash
pip install .
aios version
aios doctor
```

Console entry points installed:
- `aios` — AIOS CLI (`aios.cli.main:main`)
- `aios-daemon` — AIOS control-plane daemon (`aios.daemon.server:main`)

### Docker Control-Plane Image

Build and run the hardened, non-root control-plane container (`UID 10001`, persistent `/data/aios` volume, built-in `/health` check):

```bash
docker build -t aios:4.0.0 .
docker run -d \
  --name aios-daemon \
  -p 127.0.0.1:8420:8420 \
  -v aios-data:/data/aios \
  aios:4.0.0
```

## 2. Signed App Manifests (`app.install`)

AIOS supports Ed25519 manifest signing to prevent tampered or untrusted box app installations:

- **Automatic verification**: Any manifest carrying a `signature` block is verified against the trusted keyring (`$AIOS_HOME/keys/trusted_app_keys.json`, `$AIOS_HOME/keys/trusted_app_keys/*.pem`, `AIOS_APP_TRUSTED_KEYS`, or `--trusted-key`).
- **Strict enforcement**: Set `AIOS_REQUIRE_SIGNED_APPS=1` or pass `--require-signed` to reject unsigned manifests.

```bash
aios app install <box_id> \
  --manifest-file ./my-app.signed.json \
  --trusted-key ./publisher.pub.pem \
  --require-signed
```

Signature verification status (`signed`, `verified`, `key_id`, `algorithm`, `reason`) is recorded in installed app metadata and returned by `aios app inspect` and `aios app ls`.

## 3. Online Backups & Safe Restore

`aios backup` uses SQLite's online backup API (`sqlite3.Connection.backup`) to produce crash-consistent snapshots alongside the Brain Markdown vault (`$AIOS_HOME/brain`), wallet vault, keys, harnesses, and skills, bundled with a per-file SHA-256 manifest (`backup_manifest.json`).

```bash
# Create an online backup (root only, host CLI only)
aios backup create /backups/aios-2026-12-05.tar.gz

# Verify SHA-256 integrity, archive safety, and schema compatibility
aios backup verify /backups/aios-2026-12-05.tar.gz

# Restore into a fresh AIOS home directory (rejects path traversal, symlinks, tampering)
aios backup restore /backups/aios-2026-12-05.tar.gz --target-home /srv/aios-restored
```

Safety invariants:
- Refuses non-root agents and interactive daemon shell invocations.
- Rejects absolute paths, `..` traversal, symlinks, hardlinks, device files, unlisted files, and SHA-256 mismatches before writing anything to disk.
- Refuses to overwrite a non-empty target home or live daemon home unless `--force` is passed.

## 4. Upgrading from v3/v4 to v4/v5

1. **Take a verified backup first**:
   ```bash
   aios backup create /backups/pre-upgrade.tar.gz
   aios backup verify /backups/pre-upgrade.tar.gz
   ```
2. **Stop the running daemon**:
   ```bash
   aios daemon stop
   ```
3. **Install the new AIOS version**:
   ```bash
   pip install --upgrade .
   ```
4. **Check and apply schema migrations** (preserves all existing rows and verifies `PRAGMA integrity_check`):
   ```bash
   aios backup check-migration
   aios backup check-migration --apply
   ```
5. **Restart the daemon and verify health**:
   ```bash
   aios daemon start
   aios doctor
   ```

Rollback: stop the daemon, reinstall the previous version, and restore `/backups/pre-upgrade.tar.gz` into a clean home directory.

## 5. Release Packaging & Offline Verification

Use `scripts/release_package.py` to build release artifacts, generate `SHA256SUMS`, sign with an Ed25519 release key, and verify offline:

```bash
# Build tarball/wheel, SHA256SUMS, and Ed25519 signature
python3 scripts/release_package.py build --out dist/ --key /path/to/release.key.pem

# Verify signature and all artifact checksums offline
python3 scripts/release_package.py verify --dir dist/ --pub /path/to/release.pub.pem
```
