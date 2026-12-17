# Binary format and cryptographic protocol (v1)

Primitives: Argon2id (`argon2-cffi`), HKDF-SHA256 and AES-256-GCM (`cryptography`). No cryptographic primitives are implemented from scratch.

## Keys
| Name | Origin | Purpose |
|---|---|---|
| `VK` | 32 random bytes (CSPRNG), never derived from the password | root of record keys |
| `A` | `Argon2id(NFKC(password), salt_slot, t, m, p)` | second factor |
| `KEK` | `HKDF-SHA256(ikm = A ‖ keyfile_secret, salt = salt_slot, info = "passmgr/v1/kek")` | wraps `VK` |
| record key | `HKDF-SHA256(VK, salt = vault_id, info = "passmgr/v1/entry" ‖ kind ‖ rec_id)` | one record |

The **keyfile** is a line `PMKEY1:<base64 of 64 random bytes>:<checksum>`; the checksum (4 bytes of SHA-256) distinguishes a corrupted file from an incorrect one.
No secrets or derived keys are written to disk: only the wrapped (encrypted) `VK` and encrypted records are stored on disk.

## Vault file (big-endian)
'''
"PMVLT" | version u16 | lenght header u32 | header JSON canonico | n_entry u32 | entry*
entry = kind u8 (1 index, 2 account) | rec_id 16 | rev u64 | nonce 12 | lenght ct u32 | ct
'''
Header (plaintext, only what is needed to unlock): `cipher`, `kdf`, `vault_id`, `slots[]`.
Slot: `salt`(16), `t`, `m`, `p`, `kc`, `nonce`(12), `wrapped`(48 = encrypted VK + tag).
- `wrapped = AES-256-GCM(KEK, nonce, VK, aad = "passmgr/v1/slot" ‖ vault_id ‖ salt ‖ t ‖ m ‖ p)`.
- `kc = HMAC-SHA256(keyfile_secret, "passmgr/v1/kc" ‖ salt)[:16]`: allows identifying an "incorrect keyfile" without running Argon2 (the keyfile has 512 bits of entropy: this indicator is not exploitable).
- Each slot stores its own Argon2id parameters: changing the defaults does not break existing vaults. When reading, parameters must fall within the `KdfLimits` limits (protection against malicious headers).

## Records
- Encryption: `AES-256-GCM(record key, random 96-bit nonce, padding(plaintext), aad = "passmgr/v1/aad" ‖ vault_id ‖ kind ‖ rec_id ‖ rev)`. The plaintext is padded to multiples of 256 bytes to hide its exact length.
- **One record per account** (flat JSON of fields). The **index** (record 0) contains vault dates, a `person → account → uid` map, and for each record `rev`, `digest` (SHA-256 of the encrypted record) and `phash`.
- People and account names exist only inside encrypted records. Renaming a person or an account changes only the index (+ the date in the account record).
- On opening, the following are verified: authentic index, record set = set declared by the index, `rev` and `digest` of each record. Deletions, insertions, replacements and modifications raise `IntegrityError`; no partial data is displayed.
- `get`/`copy` decrypt only the requested record (in addition to the index); `search` and `export` decrypt everything.

## Procedures
**Unlocking**: reads the keyfile → identifies slots with a matching `kc` → derives `KEK` → opens `wrapped` → obtains `VK` → decrypts the index → verifies all digests.
**Writing** (the only allowed path: `VaultSession.transaction()`): process lock → check that the file has not changed → modify in memory → validation → encryption of changed records only → verify the blob (read back and fully decrypt) → temporary file + `fsync` → recheck → `os.replace` → directory `fsync`.
**Changing the master password**: new slot (new salt, current parameters) wrapping the *same* `VK`; records are not re-encrypted; unlocking with the new password is verified *before* replacing the file.
**Changing the keyfile** (recoverable): 1) new keyfile at `<keyfile>.new`; 2) vault accepts both old **and** new (verified); 3) atomic replacement of the keyfile; 4) vault accepts only the new one (verified); 5) final unlock. If interrupted at any point, at least one keyfile can still open the vault; rerunning `change-keyfile` cleans up leftovers (`manage verify` reports extra slots).
**Backup**: byte-for-byte copy of the encrypted file, with verification of the structure and SHA-256 of the copy; asks for confirmation before overwriting.

## Declared limitations
- **Rollback of the entire file** to a previously valid version cannot be detected without external state (design choice: not required).
- Python cannot reliably zero out strings in memory: passwords and keys remain in RAM until garbage collection.
- Random 96-bit nonces with per-record keys: collisions are negligible for the expected volumes (~200 accounts).
- Anyone possessing both the vault **and** keyfile is protected only by the master password and Argon2id (256 MiB, t=3): use a long passphrase (minimum 12 characters enforced, preferably 5+ words).
- `secure-delete` cannot guarantee physical deletion on SSDs, flash/USB drives, or copy-on-write filesystems.
- The protocol must undergo an independent review before real passwords are used.

## Import/export format
Lines `[Person: name]`, `[Account: name]`, `field = value`. The separator is the **first** `=`. Escaping in names and values: `\\ \n \r \t \s \] \uXXXX` (leading/trailing spaces in values are always `\s`). `#` at the beginning of a line = comment. Empty values, duplicates (person, account, field), misplaced lines and dates that are not ISO 8601 with a timezone are errors reported with a line number; the entire file is validated before the vault is touched. Existing dates are preserved (normalized to UTC); missing `created_at`/`updated_at` are set at import time; missing `password_changed_at` remains absent (no date is invented; `search` reports it separately).
Import is allowed only into a newly created and empty vault. The exported file contains plaintext passwords.