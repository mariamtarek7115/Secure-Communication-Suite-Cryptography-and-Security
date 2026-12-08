# AES-256-GCM vs RSA-2048 benchmark

Run mode: full
UTC timestamp: 2026-12-08T00:01:04.787354+00:00
Environment: Windows-11-10.0.26300-SP0; CPU: Intel64 Family 6 Model 183 Stepping 1, GenuineIntel; Python 3.12.10; Crypto 4.7.0

Times measure actual team module calls, including RSA PEM parsing and hashing during PSS. Keys and input data are prepared outside timed operations except for key generation and the fresh session key in hybrid encryption.
Median, mean and standard deviation are calculated across per-call batch averages. Throughput uses the median latency and plaintext size. Binary output sizes exclude serialization, signatures and message metadata. Repeated decryptions use prepared valid ciphertexts.
Chunked RSA is a deliberately inefficient experimental baseline, not a secure messaging protocol. The core hybrid measurement excludes signatures, hashes, replay protection and networking.

| Algorithm | Operation | Input (B) | Repeats × calls | Median (ms) | Mean (ms) | SD (ms) | MiB/s | Output (B) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| AES-256-GCM | keygen | 0 | 11 × 1000 | 0.000109 | 0.000109 | 0.000001 | - | - |
| RSA-2048 | keygen | 0 | 10 × 1 | 222.337800 | 221.949600 | 148.717409 | - | - |
| AES-256-GCM | encrypt | 32 | 11 × 200 | 0.030022 | 0.030802 | 0.002313 | 1.017 | 60 |
| AES-256-GCM | decrypt | 32 | 11 × 200 | 0.029572 | 0.030590 | 0.003029 | 1.032 | - |
| RSA-2048-OAEP | encrypt | 32 | 11 × 5 | 0.175200 | 0.183869 | 0.017220 | 0.174 | 256 |
| RSA-2048-OAEP | decrypt | 32 | 11 × 3 | 8.757900 | 8.779473 | 0.297340 | 0.003 | - |
| AES-256-GCM | encrypt | 64 | 11 × 200 | 0.027787 | 0.028901 | 0.002544 | 2.197 | 92 |
| AES-256-GCM | decrypt | 64 | 11 × 200 | 0.029541 | 0.030053 | 0.001745 | 2.066 | - |
| RSA-2048-OAEP | encrypt | 64 | 11 × 5 | 0.181020 | 0.206742 | 0.061821 | 0.337 | 256 |
| RSA-2048-OAEP | decrypt | 64 | 11 × 3 | 8.828933 | 8.903409 | 0.320277 | 0.007 | - |
| AES-256-GCM | encrypt | 128 | 11 × 200 | 0.028119 | 0.028514 | 0.001230 | 4.341 | 156 |
| AES-256-GCM | decrypt | 128 | 11 × 200 | 0.028649 | 0.029117 | 0.001140 | 4.261 | - |
| RSA-2048-OAEP | encrypt | 128 | 11 × 5 | 0.188960 | 0.199929 | 0.031649 | 0.646 | 256 |
| RSA-2048-OAEP | decrypt | 128 | 11 × 3 | 8.603967 | 8.630182 | 0.191888 | 0.014 | - |
| AES-256-GCM | encrypt | 190 | 11 × 200 | 0.036529 | 0.037913 | 0.004379 | 4.960 | 218 |
| AES-256-GCM | decrypt | 190 | 11 × 200 | 0.035401 | 0.036070 | 0.001913 | 5.119 | - |
| RSA-2048-OAEP | encrypt | 190 | 11 × 5 | 0.202200 | 0.224922 | 0.051397 | 0.896 | 256 |
| RSA-2048-OAEP | decrypt | 190 | 11 × 3 | 8.651600 | 8.741197 | 0.267496 | 0.021 | - |
| AES-256-GCM | encrypt | 1024 | 11 × 200 | 0.028875 | 0.029659 | 0.001483 | 33.820 | 1052 |
| AES-256-GCM | decrypt | 1024 | 11 × 200 | 0.029271 | 0.030065 | 0.001953 | 33.363 | - |
| AES-256-GCM | encrypt | 16384 | 11 × 16 | 0.034087 | 0.034111 | 0.000802 | 458.379 | 16412 |
| AES-256-GCM | decrypt | 16384 | 11 × 16 | 0.034375 | 0.036147 | 0.003162 | 454.545 | - |
| AES-256-GCM | encrypt | 65536 | 11 × 4 | 0.050600 | 0.051382 | 0.001461 | 1235.178 | 65564 |
| AES-256-GCM | decrypt | 65536 | 11 × 4 | 0.049500 | 0.049964 | 0.001498 | 1262.626 | - |
| AES-256-GCM | encrypt | 262144 | 11 × 1 | 0.106300 | 0.107664 | 0.003366 | 2351.834 | 262172 |
| AES-256-GCM | decrypt | 262144 | 11 × 1 | 0.100900 | 0.101782 | 0.003165 | 2477.701 | - |
| AES-256-GCM | encrypt | 1048576 | 11 × 1 | 0.495000 | 0.541673 | 0.107026 | 2020.202 | 1048604 |
| AES-256-GCM | decrypt | 1048576 | 11 × 1 | 0.517100 | 0.519273 | 0.042851 | 1933.862 | - |
| RSA-2048-PSS | sign | 32 | 11 × 3 | 8.742833 | 8.732403 | 0.214285 | - | 256 |
| RSA-2048-PSS | verify | 32 | 11 × 5 | 0.162980 | 0.173005 | 0.016414 | - | - |
| RSA-2048-PSS | sign | 1024 | 11 × 3 | 8.636867 | 8.637473 | 0.167327 | - | 256 |
| RSA-2048-PSS | verify | 1024 | 11 × 5 | 0.164440 | 0.167260 | 0.008325 | - | - |
| RSA-2048-PSS | sign | 65536 | 11 × 3 | 8.986867 | 8.976539 | 0.400181 | - | 256 |
| RSA-2048-PSS | verify | 65536 | 11 × 5 | 0.213940 | 0.219805 | 0.020461 | - | - |
| Hybrid (core only) | encrypt | 64 | 11 × 1 | 0.232700 | 0.235718 | 0.018184 | 0.262 | 348 |
| Hybrid (core only) | decrypt | 64 | 11 × 1 | 8.910100 | 9.477600 | 1.653944 | 0.007 | - |
| RSA chunked baseline | encrypt | 64 | 11 × 1 | 0.182600 | 0.200627 | 0.037808 | 0.334 | 256 |
| RSA chunked baseline | decrypt | 64 | 11 × 1 | 9.076900 | 9.114082 | 0.537226 | 0.007 | - |
| Hybrid (core only) | encrypt | 190 | 11 × 1 | 0.243300 | 0.244991 | 0.016587 | 0.745 | 474 |
| Hybrid (core only) | decrypt | 190 | 11 × 1 | 8.462900 | 8.671991 | 0.330573 | 0.021 | - |
| RSA chunked baseline | encrypt | 190 | 11 × 1 | 0.191900 | 0.214800 | 0.065547 | 0.944 | 256 |
| RSA chunked baseline | decrypt | 190 | 11 × 1 | 8.925100 | 8.949127 | 0.270783 | 0.020 | - |
| Hybrid (core only) | encrypt | 1024 | 11 × 1 | 0.226700 | 0.227582 | 0.012103 | 4.308 | 1308 |
| Hybrid (core only) | decrypt | 1024 | 11 × 1 | 8.954100 | 9.254000 | 0.574619 | 0.109 | - |
| RSA chunked baseline | encrypt | 1024 | 11 × 1 | 1.104800 | 1.174418 | 0.179717 | 0.884 | 1536 |
| RSA chunked baseline | decrypt | 1024 | 11 × 1 | 53.602700 | 53.620082 | 1.180469 | 0.018 | - |
| Hybrid (core only) | encrypt | 16384 | 3 × 1 | 0.267800 | 0.302833 | 0.050894 | 58.346 | 16668 |
| Hybrid (core only) | decrypt | 16384 | 3 × 1 | 9.099900 | 9.157133 | 0.111046 | 1.717 | - |
| RSA chunked baseline | encrypt | 16384 | 3 × 1 | 17.371100 | 17.544967 | 0.369994 | 0.899 | 22272 |
| RSA chunked baseline | decrypt | 16384 | 3 × 1 | 772.003100 | 774.549733 | 9.838218 | 0.020 | - |
| Hybrid (core only) | encrypt | 65536 | 3 × 1 | 0.270700 | 0.320000 | 0.077410 | 230.883 | 65820 |
| Hybrid (core only) | decrypt | 65536 | 3 × 1 | 9.773600 | 9.553200 | 0.407317 | 6.395 | - |
| RSA chunked baseline | encrypt | 65536 | 3 × 1 | 65.075500 | 65.430733 | 1.018087 | 0.960 | 88320 |
| RSA chunked baseline | decrypt | 65536 | 3 × 1 | 3060.593400 | 7977.247767 | 6991.480999 | 0.020 | - |

## Measured latency ratios

Ratios above 1 mean the numerator took longer. These are machine- and implementation-specific.

| Input (B) | Operation | RSA / AES |
|---:|---|---:|
| 32 | encrypt | 5.84× |
| 32 | decrypt | 296.16× |
| 64 | encrypt | 6.51× |
| 64 | decrypt | 298.88× |
| 128 | encrypt | 6.72× |
| 128 | decrypt | 300.33× |
| 190 | encrypt | 5.54× |
| 190 | decrypt | 244.39× |

| Input (B) | Operation | Chunked RSA / core hybrid |
|---:|---|---:|
| 64 | encrypt | 0.78× |
| 64 | decrypt | 1.02× |
| 190 | encrypt | 0.79× |
| 190 | decrypt | 1.05× |
| 1024 | encrypt | 4.87× |
| 1024 | decrypt | 5.99× |
| 16384 | encrypt | 64.87× |
| 16384 | decrypt | 84.84× |
| 65536 | encrypt | 240.40× |
| 65536 | decrypt | 313.15× |

RSA-OAEP-SHA256 with a 2048-bit modulus accepts at most 190 bytes per operation. Hybrid encryption avoids this limit by wrapping only a 32-byte session key. The actual full protocol requires separate integration benchmarks.
