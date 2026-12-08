
# Cryptographic Performance Analysis

**Project:** Secure Communication Suite  
**Author:** Mariam Ibrahim  
**Course:** CSE461 – Cryptography and Security  

## 1. Objective

The objective of this benchmark is to evaluate the performance
of AES-256-GCM and RSA-2048 and demonstrate the advantages of
using hybrid encryption in the Secure Communication Suite.

The experiments use the actual AES and RSA implementations
developed by the project team.

## 2. Algorithms Evaluated

- AES-256-GCM: Authenticated symmetric encryption.
- RSA-2048-OAEP: Asymmetric encryption and key transport.
- RSA-2048-PSS: Digital signature generation and verification.
- Core hybrid encryption: AES-GCM combined with RSA-OAEP.
- Chunked RSA: An experimental performance baseline.

## 3. Experimental Methodology

The benchmark was implemented in Python using a high-resolution
performance timer.

Each operation was executed repeatedly, and the following
statistics were recorded:

- Median execution time
- Mean execution time
- Standard deviation
- Minimum and maximum execution times
- Throughput in MiB/s
- Encrypted output size

Warm-up operations were excluded from the recorded measurements.
Correctness was verified before timing encryption and decryption.

Most experiments used 11 repetitions. RSA key generation used
10 repetitions, while the computationally expensive large-message
hybrid comparisons used 3 repetitions.

The median was selected as the primary performance metric to
reduce the influence of unusually slow measurements.

## 4. AES vs RSA Performance

### 4.1 Encryption

| Message Size | AES (ms) | RSA (ms) | AES Speedup |
|---|---:|---:|---:|
| 32 B | 0.030022 | 0.175200 | 5.84x |
| 64 B | 0.027787 | 0.181020 | 6.51x |
| 128 B | 0.028119 | 0.188960 | 6.72x |
| 190 B | 0.036529 | 0.202200 | 5.54x |

AES encryption was approximately 5.5 to 6.7 times faster than
RSA encryption for the tested common message sizes.

![Encryption comparison](benchmark_figures/encryption_comparison.png)

### 4.2 Decryption

| Message Size | AES (ms) | RSA (ms) | AES Speedup |
|---|---:|---:|---:|
| 32 B | 0.029572 | 8.757900 | 296.2x |
| 64 B | 0.029541 | 8.828933 | 298.9x |
| 128 B | 0.028649 | 8.603967 | 300.3x |
| 190 B | 0.035401 | 8.651600 | 244.4x |

AES decryption demonstrated a significantly lower execution
time than RSA decryption.

RSA private-key operations involve expensive mathematical
computations. The team's RSA implementation also imports
and parses PEM keys during every operation.

![Decryption comparison](benchmark_figures/decryption_comparison.png)

## 5. AES Scalability

AES-GCM was evaluated using messages ranging from 32 bytes
to 1 MiB.

| Message Size | Encryption (ms) | Decryption (ms) |
|---|---:|---:|
| 64 B | 0.027787 | 0.029541 |
| 1 KiB | 0.028876 | 0.029271 |
| 16 KiB | 0.034088 | 0.034375 |
| 64 KiB | 0.050600 | 0.049500 |
| 256 KiB | 0.106300 | 0.100900 |
| 1 MiB | 0.495000 | 0.517100 |

The results demonstrate that AES-GCM can efficiently encrypt
and decrypt large amounts of data.

A 1 MiB message was encrypted in approximately 0.495 ms,
corresponding to a measured throughput of 2,020 MiB/s.

![AES scalability](benchmark_figures/aes_scalability.png)

![AES throughput](benchmark_figures/aes_throughput.png)

## 6. Hybrid Encryption Analysis

RSA-2048-OAEP with SHA-256 supports a maximum plaintext
size of 190 bytes per encryption operation.

For experimental comparison, larger messages were divided
into independent RSA-OAEP blocks.

The core hybrid approach instead generates a fresh AES
session key, encrypts the message using AES-GCM, and
encrypts only the session key using RSA-OAEP.

### 6.1 Encryption Performance

| Message Size | Hybrid (ms) | Chunked RSA (ms) | Speedup |
|---|---:|---:|---:|
| 64 B | 0.2327 | 0.1826 | 0.78x |
| 190 B | 0.2433 | 0.1919 | 0.79x |
| 1 KiB | 0.2267 | 1.1048 | 4.87x |
| 16 KiB | 0.2678 | 17.3711 | 64.87x |
| 64 KiB | 0.2707 | 65.0755 | 240.40x |

### 6.2 Decryption Performance

| Message Size | Hybrid (ms) | Chunked RSA (ms) | Speedup |
|---|---:|---:|---:|
| 64 B | 8.9101 | 9.0769 | 1.02x |
| 190 B | 8.4629 | 8.9251 | 1.05x |
| 1 KiB | 8.9541 | 53.6027 | 5.99x |
| 16 KiB | 9.0999 | 772.0031 | 84.84x |
| 64 KiB | 9.7736 | 3060.5934 | 313.15x |

For small messages that fit within a single RSA block,
direct RSA encryption was slightly faster than hybrid
encryption.

However, as message size increased, the hybrid approach
demonstrated a substantial performance advantage.

For a 64 KiB message, hybrid encryption was approximately
240 times faster during encryption and 313 times faster
during decryption than the chunked RSA baseline.

![Hybrid comparison](benchmark_figures/hybrid_comparison.png)

## 7. Encrypted Output Size

| Message Size | Core Hybrid | Chunked RSA |
|---|---:|---:|
| 1 KiB | 1,308 B | 1,536 B |
| 16 KiB | 16,668 B | 22,272 B |
| 64 KiB | 65,820 B | 88,320 B |

The core hybrid approach introduces a fixed binary
overhead of 284 bytes:

- RSA-encrypted session key: 256 bytes
- AES-GCM nonce: 12 bytes
- AES-GCM authentication tag: 16 bytes

For a 64 KiB message, this corresponds to approximately
0.43% overhead, compared with 34.77% for chunked RSA.

These sizes exclude signatures, protocol metadata,
Base64 encoding and network framing.

![Output size comparison](benchmark_figures/encrypted_output_size.png)

## 8. RSA Digital Signature Performance

| Message Size | Signing (ms) | Verification (ms) |
|---|---:|---:|
| 32 B | 8.742833 | 0.162980 |
| 1 KiB | 8.636867 | 0.164440 |
| 64 KiB | 8.986867 | 0.213940 |

RSA-PSS signature verification was significantly faster
than signature generation in the tested implementation.

![RSA signatures](benchmark_figures/rsa_signatures.png)

## 9. Key Generation

| Algorithm | Median Time (ms) |
|---|---:|
| AES-256 | 0.0001091 |
| RSA-2048 | 222.3378 |

AES key generation requires generating 32 random bytes,
while RSA key-pair generation involves large prime numbers
and additional mathematical computations.

This supports generating fresh AES session keys for
individual messages while maintaining RSA user key pairs.

![Key generation](benchmark_figures/key_generation.png)

## 10. Limitations

- Results depend on the hardware, operating system,
  cryptographic library and implementation.
- RSA timings include PEM key parsing overhead.
- Core hybrid measurements exclude digital signatures,
  hashing, serialization, replay protection and networking.
- Large-message comparisons used only three repetitions.
- The 64 KiB chunked RSA decryption experiment contained
  a substantial timing outlier.
- Chunked RSA is an experimental baseline, not a
  recommended secure messaging construction.
- Performance measurements alone do not prove security.

## 11. Conclusion

The benchmark results support the hybrid cryptographic
architecture selected for the Secure Communication Suite.

AES-256-GCM provides efficient authenticated encryption
for message contents, while RSA-2048-OAEP enables secure
transport of the AES session key.

RSA-PSS provides digital signatures for message
authentication and integrity verification.

Combining symmetric and asymmetric cryptography allows
the system to benefit from the strengths of both approaches.

## 12. Reproducibility

Run from the backend directory:

    python -m benchmarks.benchmark_crypto
    python -m benchmarks.plot_results

The complete measurements are available in
`benchmark_results.csv`, with automatically generated
statistical tables in `benchmark_results.md`.
