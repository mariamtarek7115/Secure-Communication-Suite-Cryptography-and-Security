# Literature Survey

<!--
OWNER: Lujy
MARKING: "Literature survey" (25%). Critical evaluation and synthesis: each subsection
compares the options, states their weaknesses and justifies the project's choice.
References: numbers [12] onwards were added for this chapter (see 08_references.md).
Renumber all references in order of first citation when the report is assembled.
-->

This chapter reviews the cryptographic techniques that a secure communication system can
be built from, evaluates their strengths and weaknesses as reported in standards and the
research literature, and explains which techniques this project adopts and why. It ends
with a comparison with existing secure communication systems and the gap that this
project addresses. General background follows Stallings [12].

## Symmetric Encryption and Block Cipher Modes

**From DES to AES.** The Data Encryption Standard (DES) [13] was the first widely
adopted public block cipher. Its design withstood decades of cryptanalysis, including
differential cryptanalysis, but its 56-bit key proved fatal: in 1998 a purpose-built
machine costing under 250,000 USD recovered a DES key by exhaustive search in days [14].
Triple DES extended its life by applying DES three times, but it is slow in software and
its 64-bit block makes it vulnerable once large amounts of data are encrypted under one
key. NIST therefore selected Rijndael [15] as the Advanced Encryption Standard (AES) [1]
in 2001. AES has a 128-bit block, supports 128-, 192- and 256-bit keys, and is fast on
all platforms, with hardware instructions on most modern processors. No practical attack
on full AES is known. The project specification permits either AES or DES; DES is
excluded because its key length makes it insecure today, and NIST has disallowed it [42].

**Modes of operation.** A block cipher encrypts only one fixed-size block, so a *mode of
operation* is needed to encrypt longer messages [16]. The modes differ significantly in
security:

- **ECB** encrypts each block independently, so identical plaintext blocks produce
  identical ciphertext blocks. Patterns in the data remain visible, which makes ECB
  unsuitable for almost every purpose.
- **CBC** chains each block with the previous ciphertext block and a random
  initialization vector, hiding patterns. However, it provides no integrity, and its
  padding has been exploited by *padding oracle* attacks, in which an attacker decrypts
  a ciphertext by observing whether modified versions are rejected for bad padding [17].
- **CTR** turns the block cipher into a stream cipher. It is fast and parallelizable but,
  like CBC, it provides confidentiality only: an attacker can flip chosen bits of the
  plaintext by flipping the same bits of the ciphertext.
- **GCM** [2] combines CTR encryption with a polynomial authenticator, producing an
  *authentication tag* that detects any modification of the ciphertext. It is an
  *authenticated encryption* mode.

Bellare and Namprempre [18] showed that combining encryption and a MAC is secure only in
specific compositions, and that ad hoc combinations can fail. Authenticated encryption
modes such as GCM remove this source of error, which is why TLS 1.3 permits only
authenticated encryption [8]. GCM has one serious weakness: if a nonce is ever reused with
the same key, an attacker can recover the authentication key and forge messages, and
Böck et al. found servers on the Internet that made exactly this mistake [19].

**Choice for this project.** AES-256 in GCM mode, with a fresh random key and nonce for
every message. Using a new key for each message eliminates the risk of nonce reuse
entirely. The skeleton code provided with the specification uses EAX mode, another
authenticated mode, but creates a single cipher object for all messages; this design
was rejected because it encrypts every message under the same key.

## Public Key Cryptosystems

Symmetric encryption requires both parties to share a secret key in advance. Diffie and
Hellman [20] proposed public key cryptography to solve this key distribution problem,
and RSA [21] was the first practical public key encryption and signature scheme. Its
security rests on the difficulty of factoring the product of two large primes.

**RSA versus elliptic curve cryptography.** Elliptic curve cryptography (ECC), proposed
independently by Koblitz [22] and Miller [23], bases security on the discrete logarithm
problem in elliptic curve groups, for which no sub-exponential algorithm is known. ECC
therefore reaches the same security level with much smaller keys, as Table 2.1 shows.

| Security strength | RSA modulus | ECC key | Symmetric equivalent |
|------------------|------------------|------------------|------------------|
| 112 bits | 2048 bits | 224 bits | 3DES |
| 128 bits | 3072 bits | 256 bits | AES-128 |
| 256 bits | 15360 bits | 512 bits | AES-256 |

: Table 2.1: Comparable key sizes, based on NIST SP 800-57 [11] and Lenstra and Verheul [24]

ECC keys and signatures are smaller and key generation is much faster. RSA, however, is
simpler to explain, supports both encryption and signatures directly with one key pair,
and has been studied for over forty years. RSA-2048 provides 112-bit security, which NIST
considers acceptable until 2030 [11]. Because the project has an educational purpose and
must demonstrate public key *encryption* explicitly, RSA-2048 was chosen, and its
performance cost is measured in Chapter 6.

**Padding is essential.** Boneh's survey of twenty years of attacks on RSA [25] shows that
most practical breaks target the way RSA is used rather than the factoring problem.
"Textbook" RSA is deterministic and malleable. The older PKCS#1 v1.5 encryption padding
was broken by Bleichenbacher's adaptive chosen-ciphertext attack [9], which only needs to
learn whether a modified ciphertext has valid padding. OAEP [26], standardized in PKCS#1
v2 [3], has a security proof, but Manger [10] showed that an implementation that reveals
*which* decryption step failed can still be attacked. Two conclusions follow: use OAEP,
and report every decryption failure identically.

For signatures, the deterministic PKCS#1 v1.5 scheme is still widely deployed but lacks a
tight security proof. The Probabilistic Signature Scheme (PSS) [27] adds a random salt and
is provably secure; TLS 1.3 requires it for RSA signatures [8]. The project therefore uses
RSA-OAEP with SHA-256 for key transport and RSA-PSS with SHA-256 for signatures.

**Hybrid encryption.** Public key encryption is orders of magnitude slower than symmetric
encryption and can only encrypt short inputs (190 bytes for RSA-2048 with OAEP and
SHA-256). Practical systems such as TLS, PGP and Signal therefore all use *hybrid*
encryption: a public key mechanism establishes a symmetric session key, which then
encrypts the data. The project follows the same approach.

## Hash Functions and Message Authentication

**The rise and fall of MD5 and SHA-1.** A cryptographic hash function must resist
preimage, second-preimage and collision attacks. MD5, with a 128-bit output, was widely
used until Wang and Yu demonstrated practical collisions in 2005 [28]. SHA-1, with a
160-bit output, followed: Stevens et al. produced the first full SHA-1 collision in 2017
[29]. Collisions allow an attacker to obtain a signature on one document that is also
valid for another. The SHA-2 family [4] has no known practical attack, and SHA-256 is the
default hash in TLS 1.3 [8]. Although the specification allows MD5, the project uses
SHA-256 throughout: for content hashes, inside OAEP and PSS, in HMAC and HKDF, and for key
fingerprints.

**Hash, MAC and signature.** Three related mechanisms provide integrity, with different
guarantees:

| Mechanism | Key needed to create | Key needed to verify | Detects deliberate tampering | Non-repudiation |
|------------------|------------------|------------------|------------------|------------------------|
| Hash (SHA-256) | None | None | No: anyone can recompute it | No |
| MAC (HMAC-SHA-256) | Shared secret | Same shared secret | Yes | No: either party could have created it |
| Digital signature (RSA-PSS) | Sender's private key | Sender's public key | Yes | Yes |

: Table 2.2: Comparison of integrity mechanisms

A common error is to build a MAC as $H(K \,\|\, m)$. For Merkle–Damgård hash functions such
as SHA-256, this construction is vulnerable to *length extension*: an attacker can append
data to the message and compute a valid tag without the key. HMAC [5], [30] nests two
hash computations, is immune to length extension, and has a security proof under
assumptions on the underlying compression function. A second, implementation-level pitfall is comparing tags with an
ordinary equality test, which can leak how many leading bytes matched through timing
differences [31].

The project uses all three mechanisms where each fits: hashes for fast corruption checks
and fingerprints, HMAC for login tokens (a secret held only by the server), and signatures
for messages, where non-repudiation is required.

## Key Management and Key Derivation

Cryptography moves the problem of protecting data to the problem of protecting keys.
NIST SP 800-57 [11] describes the key lifecycle: generation, distribution, storage, use,
rotation and destruction.

**Distribution and trust.** Public keys need not be secret, but they must be
*authentic*: if an attacker substitutes their own public key for a user's, they can read
messages intended for that user. Three approaches exist. A **public key infrastructure**
(PKI) uses certificate authorities that sign certificates binding names to keys [32]; it
scales to the whole Internet but requires trusting the authorities. The **web of trust**
used by PGP lets users sign each other's keys, avoiding central authorities but proving
hard for non-experts. **Trust on first use with fingerprint verification**, used by SSH
and Signal, accepts a key the first time and lets users confirm it by comparing short
fingerprints. The project uses a server-hosted public key directory combined with
fingerprint verification, which suits a single-server system without the cost of a PKI.

**Deriving keys from passwords and from keys.** Keys protecting stored data are often
derived from a user's password. Passwords have low entropy, so the derivation must be
deliberately slow to resist guessing. PBKDF2 [33] repeats a hash many times but can be
accelerated cheaply on GPUs. bcrypt [34] is more resistant, and scrypt [7] and Argon2 [35]
are *memory-hard*: each guess requires a large amount of memory, which makes custom
hardware attacks expensive. Argon2 won the Password Hashing Competition in 2015.
Deriving keys from a high-entropy secret, such as a session key, is a different problem:
no slowness is needed, and HKDF [6], [36] is the standard tool.

**Choice for this project.** Private keys are stored only in encrypted form, under a key
derived from the user's password with a slow, salted function, and are decrypted only into
server memory during a login session. HKDF derives separate sub-keys from high-entropy
material. Keys are rotated on request, and old public keys are kept so that old signatures
remain verifiable.

## Authentication Mechanisms

**Password-based authentication** remains the most common mechanism. Passwords must never
be stored in plaintext or with a fast hash; instead, a unique random salt defeats
precomputed tables, and a slow hash such as bcrypt [34] or Argon2 [35] limits guessing
after a database breach. NIST SP 800-63B [37] also recommends checking new passwords
against lists of compromised passwords, limiting failed login attempts, and returning the
same error whether the username or the password is wrong, so attackers cannot discover
which accounts exist (*user enumeration*).

**Certificate-based authentication** proves identity by demonstrating possession of a
private key certified by a trusted authority, as in mutual TLS [8], [32]. It resists
phishing and password reuse but requires a PKI and certificate management on every
client, which is heavy for a small system.

**Session tokens.** After login, a server must recognize the user on each request without
asking for the password again. A token signed with a server-side HMAC key lets the server
verify, without storing session state, that the token was issued by itself and has not
expired. JSON Web Tokens are a widely used format for such tokens.

**Choice for this project.** Password-based authentication, since the specification
permits it and it requires no client certificates. Passwords are hashed with Argon2id [35],
login failures return a single generic error, and access tokens are signed with
HMAC-SHA-256 and expire after one hour.

## Secure Communication Protocols and Existing Systems

**TLS 1.3** [8] secures most Internet traffic. It uses ephemeral Diffie–Hellman key
exchange, which provides *forward secrecy*: compromising a server's long-term key later
does not reveal past sessions. However, TLS protects data only *in transit* between two
endpoints; data stored on a server is unprotected unless encrypted separately.

**OpenPGP** [39] provides end-to-end encryption and signatures for email and files using
hybrid encryption, which is the same structure as this project. It lacks forward secrecy,
and its web of trust has proved difficult for ordinary users.

**The Signal Protocol** [40] is considered the state of the art for messaging. Its Double
Ratchet derives a new key for every message, providing both forward secrecy and
recovery after a compromise, and keys never leave users' devices. Cohn-Gordon et al. [41]
gave a formal security analysis of the protocol.

**Replay protection** is a requirement in all of these protocols. Syverson [38]
classified replay attacks, in which a valid message is recorded and delivered again; the
standard countermeasures are unique message identifiers, sequence numbers and timestamps.
TLS uses implicit sequence numbers, and this project uses unique identifiers combined
with a timestamp window.

**How this project compares.** The suite combines TLS for data in transit with
signed, message-level encryption for data at rest, so messages remain encrypted in
the server's database. Unlike OpenPGP and Signal, it is not end-to-end encrypted: the
server performs the encryption and decryption and holds users' unlocked private keys
during a session (a trusted-server model). Compared with Signal, it deliberately makes two simplifications:
private keys are held on the server (encrypted), so that all cryptography runs in Python
as the specification requires, and it has no forward secrecy. These trade-offs are
discussed in Chapter 7.

## Summary and Research Gap

Table 2.3 summarizes the alternatives reviewed and the choices made.

| Area | Options reviewed | Weaknesses found | Choice |
|------------|------------------|------------------------------|------------------|
| Block cipher | DES, 3DES, AES | DES: 56-bit key broken [14]; 3DES: slow, 64-bit block | AES-256 |
| Mode | ECB, CBC, CTR, GCM | ECB leaks patterns; CBC/CTR lack integrity [17], [18]; GCM fails on nonce reuse [19] | GCM, new key and nonce per message |
| Public key | RSA, ECC | RSA: large keys, slower; ECC: less suited to demonstrating encryption | RSA-2048 |
| RSA padding | Textbook, PKCS#1 v1.5, OAEP / PSS | Textbook malleable; v1.5 padding oracle [9] | OAEP and PSS, uniform errors |
| Hash | MD5, SHA-1, SHA-256 | MD5 and SHA-1 collisions [28], [29] | SHA-256 |
| Message integrity | Hash, HMAC, signature | Hash forgeable; HMAC lacks non-repudiation | Signature, plus hash and GCM tag |
| Password storage | Fast hash, PBKDF2, bcrypt, scrypt, Argon2 | Fast hashes and PBKDF2 GPU-friendly | Argon2id for passwords; slow KDF for key storage |
| Key distribution | PKI, web of trust, directory with fingerprints | PKI heavy; web of trust hard to use | Directory with fingerprints |
| Replay | Sequence numbers, identifiers, timestamps | Each alone incomplete [38] | Identifier and timestamp window |

: Table 2.3: Summary of techniques reviewed and chosen

The literature shows that strong primitives are necessary but not sufficient: most
practical failures come from how primitives are *combined and used*, for example padding
oracles [9], [17], nonce reuse [19], non-constant-time comparison [31] or MAC-then-encrypt
compositions [18]. Production systems such as TLS and Signal solve these problems, but
their complexity makes them hard to study as a whole, and educational examples usually
demonstrate a single primitive in isolation, often with insecure modes or reused keys, as
in the skeleton code provided with this project.

This project addresses that gap: a **modular, fully tested suite that integrates every
primitive of the course into one working system**, in which each design decision above is implemented
explicitly, each attack discussed in this chapter (tampering, forgery, replay, key
substitution and padding oracles) is reproduced by an automated test, and each module can
be examined on its own while still working as part of a complete, real-time messaging
application.
