## Key Management Module

<!--
OWNER: Jana
PHASE QUESTION ANSWERED: Phase 3 Q1: How does the key management module secure key distribution and storage?
SOURCE: backend/app/key_management/key_manager.py, key_storage.py, backend/app/database/models.py,
backend/app/api/key_routes.py, backend/tests/test_key_management.py
TODO before submission: once rsa_module and hashing_module are merged into main, re-run
test_key_management.py on main and confirm the numbers in the "Testing" subsection.
-->

### Overview

The key management module is responsible for every RSA key pair in the system, from its
creation to its retirement. It answers two questions that the cryptographic modules
leave open: how a sender obtains the correct public key of a recipient (**distribution**),
and how a user's private key is kept on the server without the server being able to read
it at rest (**storage**).

In summary, the module secures key distribution and storage as follows:

- **Distribution.** Public keys are published through an authenticated directory that
  always returns the owner's single active key together with its SHA-256 fingerprint [4],
  so users can confirm out of band that they hold the correct key.
- **Storage.** Private keys are never written to disk in the clear. Each private key is
  encrypted with AES-256-GCM [1], [2] under a key derived from the owner's password with
  scrypt [7]. Neither the password nor the derived key is stored.
- **Use.** A private key is decrypted only at login, held in server memory only, and
  wiped at logout or when the session expires.

The module consists of two files: `key_storage.py`, which protects private keys at rest,
and `key_manager.py`, which handles generation, distribution and the key life cycle. Its
data is kept in the `keys` table of the database (Section 5.4.6), and its functions follow
section 5 of the interface contract (`docs/interface_contract.md`).

### Key Generation

Each user received an RSA-2048 key pair at registration, when the authentication module
called `create_user_keys()`. The key pair itself was produced by `generate_rsa_keypair()`
in the public key module (Section 5.2), which enforces the 2048-bit minimum. The key
management module then:

1. encrypted the private key with `key_storage.encrypt_private_key()`;
2. computed the fingerprint of the public key with `hashing_module.fingerprint()`;
3. stored the public key, the encrypted private key and the fingerprint in one row of the
   `keys` table, marked as active.

The unencrypted private key existed only in memory during these steps and was never
returned to the caller or logged. Keys passed between modules only as PEM-encoded bytes,
as the interface contract requires.

### Key Distribution

A sender needs the recipient's public key to encrypt the session key, and a recipient
needs the sender's public key to verify the signature. The module provides these through
`get_public_key()` and, over HTTP, through the route `GET /api/keys/{username}`, which
returns the username, the public key and its fingerprint.

Three design decisions protect this distribution:

- **Authenticated access.** The route requires a valid login token, so the directory
  cannot be enumerated anonymously.
- **One active key per user.** Only the active key is returned, so a sender always
  encrypts with the current key and never with a retired one.
- **Fingerprints.** A public key served by a compromised or impersonated server could be
  replaced by an attacker's key (a man-in-the-middle attack). The fingerprint, a SHA-256
  hash of the key's DER encoding shown as 32 hexadecimal pairs, lets two users compare
  their keys through a separate channel, such as in person. The "My Keys" page displays
  the fingerprint for this purpose.

### Protecting Private Keys at Rest

All cryptography runs on the server (Section 3), so the server must store each user's
private key. To ensure that a stolen database does not reveal any private key, the key is
encrypted before storage with a key that the server does not keep: it is derived from the
user's password at the moment it is needed. Table 5.4.1 lists the parameters.

| Parameter | Value | Justification |
|---|---|---|
| Key derivation function | scrypt [7] | Memory-hard: slows down password guessing on GPUs and dedicated hardware |
| scrypt cost | N = 2^17, r = 8, p = 1 | About 128 MiB of memory per derivation |
| Salt | 16 random bytes, new for every encryption | Equal passwords give different keys; precomputed tables are useless |
| Cipher | AES-256-GCM [1], [2] | Confidentiality and integrity in one operation |
| Nonce | 12 random bytes, new for every encryption | A nonce is never reused with the same key |
| Tag | 16 bytes | Detects a wrong password or any change to the stored data |

: Table 5.4.1: Parameters for private key encryption at rest

A fast hash such as SHA-256 was deliberately not used to derive the key. Its speed is an
advantage for integrity checks but a weakness here, because an attacker who steals the
database could test billions of candidate passwords per second. scrypt makes each guess
cost both time and memory, which limits large-scale guessing.

`encrypt_private_key()` returns one self-contained value laid out as
`salt (16) | nonce (12) | tag (16) | ciphertext`. The salt and nonce are not secret, so
storing them with the ciphertext is safe and allows decryption with the password alone.
The value is stored in Base64, following the contract's convention for binary data.

`decrypt_private_key()` re-derives the key from the password and the stored salt and
decrypts with GCM. If the password is wrong, the derived key is wrong and the GCM tag does
not verify; the function then raises `AuthenticationError`. Because GCM authenticates the
ciphertext, the module never returns a corrupted private key: any modification of the
stored value is detected in the same way.

### Key Life Cycle: Unlock, Lock and Rotation

**Unlock.** After the authentication module verified a user's password at login, it
called `unlock_private_key()`. The module decrypted all of the user's private keys,
including retired ones (see rotation below), and kept them in a dictionary in server
memory, keyed by username. This dictionary is never written to disk and is protected by a
lock because the server handles requests in several threads.

**Lock and expiry.** At logout, `lock_private_key()` removed the user's keys from memory.
A user who closes the browser without logging out would otherwise leave an unlocked key in
memory indefinitely, so each unlocked entry also carries an expiry time equal to the login
token's lifetime (60 minutes by default). Expired entries are wiped the next time they are
accessed, and the user must log in again.

**Rotation.** Rotation limits the damage if a key is ever exposed and is good practice in
key management [11]. `rotate_keys()`, exposed as `POST /api/keys/rotate`, required the
current password, which the module checked by decrypting the active private key. It then
generated a new key pair, marked the old key inactive and saved both changes in one
database transaction, so a user never has zero or two active keys.

Retired keys are never deleted, because messages sent before the rotation were encrypted
for, or signed with, the old key. To open such messages, each row of the `messages` table
records the identifiers of the sender's and recipient's keys that were active when it was
sent (`sender_key_id`, `recipient_key_id`). The module provides `get_public_key_by_id()` and
`get_private_key_by_id()` to fetch exactly those keys. The second function returns a key
only if it belongs to the requesting user, so one user cannot obtain another user's
private key.

### Database Design

The module owns the database schema, implemented with SQLAlchemy on SQLite. Table 5.4.2
summarises the tables.

| Table | Main columns | Sensitive data and how it is protected |
|---|---|---|
| `users` | `id`, `username` (unique), `password_hash`, `created_at` | Password stored only as an Argon2id hash (Section 5.5) |
| `keys` | `id`, `user_id`, `public_key_pem`, `encrypted_private_key`, `fingerprint`, `is_active`, `created_at` | Private key stored only encrypted (Table 5.4.1) |
| `messages` | `id`, `message_id` (unique), `sender`, `recipient`, `timestamp`, `payload_json`, `sender_key_id`, `recipient_key_id`, `created_at` | Content stored only as ciphertext inside `payload_json` |

: Table 5.4.2: Database tables

The schema enforces three rules: no plaintext passwords, no plaintext messages and no
unencrypted private keys in any table. Foreign keys link each key to its user and each
message to the keys used, and SQLite's foreign key enforcement is switched on for every
connection. Timestamps are stored as Unix seconds, as the interface contract requires.

### Testing

The module was tested with pytest in `tests/test_key_management.py`. Each test used a
fresh in-memory database, so tests were independent and never touched the real database
file. The tests covered three groups:

- **Storage:** an encryption and decryption round trip; rejection of a wrong password;
  different output for the same key and password (random salt and nonce); the absence of
  the private key text in the stored value; and detection of a modified or truncated value.
- **Life cycle:** keys are locked until login; unlocking yields the private key matching
  the stored public key; a wrong password fails to unlock; logout and session expiry wipe
  the key from memory; rotation keeps exactly one active key and preserves the old key;
  rotation with a wrong password changes nothing; old keys remain available after
  rotation; and a user cannot obtain another user's private key.
- **HTTP routes:** both routes reject requests without a token (HTTP 401); key lookup
  returns the correct key and fingerprint or HTTP 404 for an unknown user; rotation returns
  the new key, and a wrong password returns HTTP 401.

All 26 tests passed when run with the public key and hashing modules (Sections 5.2
and 5.3). During testing only, the scrypt cost was lowered to N = 2^10 so the suite ran in
seconds; the production value of N = 2^17 was unchanged.

### Limitations

- **Forgotten password.** The private key can be decrypted only with the user's password.
  If the password is forgotten, the private key and all messages encrypted for it are
  permanently lost. This is an inherent trade-off of password-based protection.
- **Server-side keys.** While a user is logged in, the private key is in server memory, so
  an attacker who compromises the running server could read it (Section 3). A production
  messenger would keep private keys on the user's device.
- **Login time grows with rotations.** Every key is decrypted at login, and each
  decryption runs scrypt. After many rotations, login becomes noticeably slower.
- **No revocation or password change.** A key can be retired by rotation but not revoked
  separately, and the private keys cannot be re-encrypted under a new password. Both were
  outside the agreed scope of version 1.
- **Server restart.** Unlocked keys are held only in memory, so restarting the server logs
  out all users from the point of view of key management; they must log in again.
