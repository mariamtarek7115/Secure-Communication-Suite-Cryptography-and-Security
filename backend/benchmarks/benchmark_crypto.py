"""Benchmark the team's AES-256-GCM and RSA-2048 implementations.
Owner: Mariam Ibrahim. Run from backend: python -m benchmarks.benchmark_aes_rsa
Use --quick for a preliminary run; --out sets the report directory.
Chunked RSA is an experimental baseline, NOT a secure messaging protocol.
"""
from __future__ import annotations

import argparse
import csv
import os
import platform
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import Crypto
from app.crypto import aes_module as aes, rsa_module as rsa

DOCS_DIR = Path(__file__).resolve().parents[2] / 'docs'
RSA_BITS = 2048
OAEP_MAX_INPUT = RSA_BITS // 8 - 2 * 32 - 2
COMMON_SIZES = (32, 64, 128, 190)
AES_SIZES = COMMON_SIZES + (1024, 16384, 65536, 262144, 1048576)


def measure(fn: Callable[[], object], repeats: int, inner: int = 1) -> dict:
    """Measure per-call latency across batches; warm-up is excluded."""
    fn()
    samples = []
    for _ in range(repeats):
        start = time.perf_counter_ns()
        for _ in range(inner):
            fn()
        samples.append((time.perf_counter_ns() - start) / inner / 1e6)
    return dict(repeats=repeats, calls_per_repeat=inner,
                median_ms=statistics.median(samples), mean_ms=statistics.mean(samples),
                stddev_ms=statistics.pstdev(samples), min_ms=min(samples), max_ms=max(samples))


def add(rows, algorithm, operation, size, fn, repeats, inner=1, output_bytes=None):
    stats = measure(fn, repeats, inner)
    throughput = (size / (stats['median_ms'] / 1000) / 1024**2
                  if size and operation in ('encrypt', 'decrypt') else None)
    row = dict(algorithm=algorithm, operation=operation, size_bytes=size,
               output_bytes=output_bytes, throughput_mib_s=throughput, **stats)
    rows.append(row)
    print(f'{algorithm:22} {operation:12} {size:9,} B  {stats["median_ms"]:12.6f} ms', flush=True)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(quick):
    rows = []
    repeats, key_repeats = (3, 3) if quick else (11, 10)
    key = aes.generate_aes_key()
    private, public = rsa.generate_rsa_keypair(RSA_BITS)
    add(rows, 'AES-256-GCM', 'keygen', 0, aes.generate_aes_key, repeats, 1000)
    add(rows, 'RSA-2048', 'keygen', 0, lambda: rsa.generate_rsa_keypair(RSA_BITS), key_repeats)
    for size in AES_SIZES:
        data = os.urandom(size)
        nonce, ct, tag = aes.aes_encrypt(key, data)
        require(aes.aes_decrypt(key, nonce, ct, tag) == data, 'AES round trip failed')
        inner = max(1, min(200, 262144 // size))
        add(rows, 'AES-256-GCM', 'encrypt', size, lambda: aes.aes_encrypt(key, data), repeats, inner, len(nonce)+len(ct)+len(tag))
        add(rows, 'AES-256-GCM', 'decrypt', size, lambda: aes.aes_decrypt(key, nonce, ct, tag), repeats, inner)
        if size in COMMON_SIZES:
            wrapped = rsa.rsa_encrypt(public, data)
            require(rsa.rsa_decrypt(private, wrapped) == data, 'RSA round trip failed')
            add(rows, 'RSA-2048-OAEP', 'encrypt', size, lambda: rsa.rsa_encrypt(public, data), repeats, 5, len(wrapped))
            add(rows, 'RSA-2048-OAEP', 'decrypt', size, lambda: rsa.rsa_decrypt(private, wrapped), repeats, 3)

    for size in (32, 1024, 65536):
        data = os.urandom(size)
        signature = rsa.rsa_sign(private, data)
        require(rsa.rsa_verify(public, data, signature), 'RSA signature failed')
        add(rows, 'RSA-2048-PSS', 'sign', size, lambda: rsa.rsa_sign(private, data), repeats, 3, len(signature))
        add(rows, 'RSA-2048-PSS', 'verify', size, lambda: rsa.rsa_verify(public, data, signature), repeats, 5)

    # Simplified hybrid: no message schema, signature, hashing or replay guard.
    def hybrid_encrypt(data):
        session_key = aes.generate_aes_key()
        return rsa.rsa_encrypt(public, session_key), aes.aes_encrypt(session_key, data)

    def hybrid_decrypt(blob):
        wrapped, (nonce, ct, tag) = blob
        return aes.aes_decrypt(rsa.rsa_decrypt(private, wrapped), nonce, ct, tag)

    def chunk_encrypt(data):
        return [rsa.rsa_encrypt(public, data[i:i+OAEP_MAX_INPUT])
                for i in range(0, len(data), OAEP_MAX_INPUT)]

    def chunk_decrypt(chunks):
        return b''.join(rsa.rsa_decrypt(private, chunk) for chunk in chunks)

    for size in ((64, 1024) if quick else (64, 190, 1024, 16384, 65536)):
        data = os.urandom(size)
        h_blob, r_blob = hybrid_encrypt(data), chunk_encrypt(data)
        require(hybrid_decrypt(h_blob) == data, 'Hybrid round trip failed')
        require(chunk_decrypt(r_blob) == data, 'Chunked RSA round trip failed')
        count = 3 if size >= 16384 else repeats
        add(rows, 'Hybrid (core only)', 'encrypt', size, lambda: hybrid_encrypt(data), count, output_bytes=len(h_blob[0])+sum(map(len, h_blob[1])))
        add(rows, 'Hybrid (core only)', 'decrypt', size, lambda: hybrid_decrypt(h_blob), count)
        add(rows, 'RSA chunked baseline', 'encrypt', size, lambda: chunk_encrypt(data), count, output_bytes=sum(map(len, r_blob)))
        add(rows, 'RSA chunked baseline', 'decrypt', size, lambda: chunk_decrypt(r_blob), count)
    return rows


def write_reports(rows, out, quick):
    out.mkdir(parents=True, exist_ok=True)
    with (out / 'benchmark_results.csv').open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    lines = ['# AES-256-GCM vs RSA-2048 benchmark', '',
             f'Run mode: {"quick (preliminary)" if quick else "full"}',
             f'UTC timestamp: {datetime.now(timezone.utc).isoformat()}',
             f'Environment: {platform.platform()}; CPU: {platform.processor() or platform.machine()}; Python {platform.python_version()}; Crypto {Crypto.__version__}', '',
             'Times measure actual team module calls, including RSA PEM parsing and hashing during PSS. Keys and input data are prepared outside timed operations except for key generation and the fresh session key in hybrid encryption.',
             'Median, mean and standard deviation are calculated across per-call batch averages. Throughput uses the median latency and plaintext size. Binary output sizes exclude serialization, signatures and message metadata. Repeated decryptions use prepared valid ciphertexts.',
             'Chunked RSA is a deliberately inefficient experimental baseline, not a secure messaging protocol. The core hybrid measurement excludes signatures, hashes, replay protection and networking.', '',
             '| Algorithm | Operation | Input (B) | Repeats × calls | Median (ms) | Mean (ms) | SD (ms) | MiB/s | Output (B) |',
             '|---|---|---:|---:|---:|---:|---:|---:|---:|']
    for r in rows:
        rate = '-' if r['throughput_mib_s'] is None else f'{r["throughput_mib_s"]:.3f}'
        output = '-' if r['output_bytes'] is None else str(r['output_bytes'])
        lines.append(f'| {r["algorithm"]} | {r["operation"]} | {r["size_bytes"]} | {r["repeats"]} × {r["calls_per_repeat"]} | {r["median_ms"]:.6f} | {r["mean_ms"]:.6f} | {r["stddev_ms"]:.6f} | {rate} | {output} |')
    lookup = {(r['algorithm'], r['operation'], r['size_bytes']): r['median_ms'] for r in rows}
    lines += ['', '## Measured latency ratios', '', 'Ratios above 1 mean the numerator took longer. These are machine- and implementation-specific.', '', '| Input (B) | Operation | RSA / AES |', '|---:|---|---:|']
    for size in COMMON_SIZES:
        for op in ('encrypt', 'decrypt'):
            ratio = lookup['RSA-2048-OAEP', op, size] / lookup['AES-256-GCM', op, size]
            lines.append(f'| {size} | {op} | {ratio:.2f}× |')
    lines += ['', '| Input (B) | Operation | Chunked RSA / core hybrid |', '|---:|---|---:|']
    for r in rows:
        if r['algorithm'] == 'RSA chunked baseline':
            size, op = r['size_bytes'], r['operation']
            ratio = r['median_ms'] / lookup['Hybrid (core only)', op, size]
            lines.append(f'| {size} | {op} | {ratio:.2f}× |')
    lines += ['', 'RSA-OAEP-SHA256 with a 2048-bit modulus accepts at most 190 bytes per operation. Hybrid encryption avoids this limit by wrapping only a 32-byte session key. The actual full protocol requires separate integration benchmarks.']
    (out / 'benchmark_results.md').write_text('\n'.join(lines)+'\n', encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--quick', action='store_true', help='Fewer repetitions and smaller chunked-RSA workload')
    parser.add_argument('--out', type=Path, default=DOCS_DIR)
    args = parser.parse_args()
    rows = run(args.quick)
    write_reports(rows, args.out, args.quick)
    print(f'Wrote {len(rows)} measurement rows to {args.out.resolve()}')


if __name__ == '__main__':
    main()
