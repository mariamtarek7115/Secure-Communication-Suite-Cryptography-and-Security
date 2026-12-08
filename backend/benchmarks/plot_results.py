"""Generate report figures from the team's benchmark CSV.
Owner: Mariam Ibrahim.
Run from backend: python -m benchmarks.plot_results
"""
from pathlib import Path
import argparse
import csv
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np

DOCS = Path(__file__).resolve().parents[2] / 'docs'
AES = 'AES-256-GCM'
RSA = 'RSA-2048-OAEP'
HYBRID = 'Hybrid (core only)'
CHUNKED = 'RSA chunked baseline'


def read_results(path):
    rows = {}
    with path.open(encoding='utf-8-sig', newline='') as f:
        for row in csv.DictReader(f):
            key = (row['algorithm'], row['operation'], int(row['size_bytes']))
            if key in rows:
                raise ValueError(f'Duplicate measurement: {key}')
            rows[key] = {field: float(row[field]) if row[field] else None
                         for field in ('median_ms', 'throughput_mib_s', 'output_bytes')}
    return rows


def size_label(n):
    if n >= 1048576:
        return f'{n / 1048576:g} MiB'
    if n >= 1024:
        return f'{n / 1024:g} KiB'
    return f'{n} B'


def sizes_for(rows, algorithm, operation):
    return sorted(n for a, op, n in rows if a == algorithm and op == operation)


def values(rows, algorithm, operation, sizes, metric='median_ms'):
    return [rows[algorithm, operation, n][metric] for n in sizes]


def finish(fig, ax, out, filename, title, ylabel, log=False, note=None):
    ax.set_title(title, fontweight='bold', pad=15)
    ax.set_ylabel(ylabel)
    if log:
        ax.set_yscale('log')
    ax.grid(axis='y', alpha=.25, which='both')
    ax.set_axisbelow(True)
    if note:
        fig.text(.5, .015, note, ha='center', fontsize=8, wrap=True)
    fig.tight_layout(rect=(0, .055 if note else 0, 1, 1))
    fig.savefig(out / filename, dpi=300, bbox_inches='tight')
    plt.close(fig)
    print(f'Created {filename}')


def grouped(ax, labels, series):
    x = np.arange(len(labels))
    width = .8 / len(series)
    for i, (name, vals) in enumerate(series):
        ax.bar(x + (i-(len(series)-1)/2)*width, vals, width, label=name)
    ax.set_xticks(x, labels)
    ax.legend()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--csv', type=Path, default=DOCS/'benchmark_results.csv')
    parser.add_argument('--out', type=Path, default=DOCS/'benchmark_figures')
    args = parser.parse_args()
    rows = read_results(args.csv)
    args.out.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({'font.size': 11, 'axes.spines.top': False,
                         'axes.spines.right': False})

    # 1–2: compare identical payload sizes.
    for op, filename in [('encrypt','encryption_comparison.png'),
                         ('decrypt','decryption_comparison.png')]:
        sizes = sorted(set(sizes_for(rows,AES,op)) & set(sizes_for(rows,RSA,op)))
        fig, ax = plt.subplots(figsize=(8, 5))
        grouped(ax, [size_label(n) for n in sizes], [
            (AES, values(rows,AES,op,sizes)), (RSA, values(rows,RSA,op,sizes))])
        ax.set_xlabel('Plaintext size')
        finish(fig,ax,args.out,filename,f'AES vs RSA: {op}ion',
               'Median latency (ms)', log=(op=='decrypt'),
               note='RSA timings include PEM key parsing. Lower is better.')

    # 3–4: numeric log x-axis preserves the spacing between payload sizes.
    sizes = sizes_for(rows,AES,'encrypt')
    for metric, filename, title, ylabel in [
        ('median_ms','aes_scalability.png','AES-256-GCM scalability','Median latency (ms)'),
        ('throughput_mib_s','aes_throughput.png','AES-256-GCM throughput','Throughput (MiB/s)')]:
        fig, ax = plt.subplots(figsize=(9,5))
        for op in ('encrypt','decrypt'):
            ax.plot(sizes,values(rows,AES,op,sizes,metric),marker='o',label=op.capitalize())
        ax.set_xscale('log',base=2)
        # Avoid overlapping labels for the very close small payload sizes.
        ticks = [n for n in sizes if n not in (190,)]
        ax.set_xticks(ticks,[size_label(n) for n in ticks],rotation=35,ha='right')
        ax.set_xlabel('Plaintext size')
        ax.legend()
        finish(fig,ax,args.out,filename,title,ylabel,log=True)

    # 5: both operations, log scale to keep small timings visible.
    sizes = sorted(set(sizes_for(rows,HYBRID,'encrypt')) & set(sizes_for(rows,CHUNKED,'encrypt')))
    fig, ax = plt.subplots(figsize=(10,6))
    for algorithm, style in [(HYBRID,'-'),(CHUNKED,'--')]:
        for op, marker in [('encrypt','o'),('decrypt','s')]:
            ax.plot(sizes,values(rows,algorithm,op,sizes),linestyle=style,
                    marker=marker,label=f'{algorithm}: {op}')
    ax.set_xscale('log',base=2)
    ax.set_xticks(sizes,[size_label(n) for n in sizes])
    ax.set_xlabel('Plaintext size')
    ax.legend(fontsize=9)
    finish(fig,ax,args.out,'hybrid_comparison.png','Core hybrid vs chunked RSA',
           'Median latency (ms, log scale)',log=True,
           note='Core hybrid excludes signatures and protocol processing. Chunked RSA is an experimental baseline.')

    # 6: compare overhead rather than letting large payloads obscure small ones.
    fig, ax = plt.subplots(figsize=(9,5))
    grouped(ax,[size_label(n) for n in sizes],[(algorithm,[v-n for v,n in zip(
        values(rows,algorithm,'encrypt',sizes,'output_bytes'),sizes)])
        for algorithm in (HYBRID,CHUNKED)])
    ax.set_xlabel('Plaintext size')
    finish(fig,ax,args.out,'encrypted_output_size.png','Encrypted output overhead',
           'Additional binary bytes (log scale)',log=True,
           note='Overhead = encrypted output size minus plaintext size; excludes protocol metadata.')

    # 7: key generation spans several orders of magnitude.
    fig, ax = plt.subplots(figsize=(7,5))
    vals = [rows[a,'keygen',0]['median_ms'] for a in (AES,'RSA-2048')]
    bars = ax.bar(['AES-256 key','RSA-2048 key pair'],vals)
    ax.bar_label(bars,labels=[f'{v:.6g} ms' for v in vals],padding=4)
    ax.set_ylim(min(vals)/5,max(vals)*5)
    finish(fig,ax,args.out,'key_generation.png','Key generation latency',
           'Median latency (ms, log scale)',log=True)

    # 8: signatures are distinct from encryption.
    sizes = sizes_for(rows,'RSA-2048-PSS','sign')
    fig, ax = plt.subplots(figsize=(8,5))
    grouped(ax,[size_label(n) for n in sizes],[(op.capitalize(),
        values(rows,'RSA-2048-PSS',op,sizes)) for op in ('sign','verify')])
    ax.set_xlabel('Message size')
    finish(fig,ax,args.out,'rsa_signatures.png','RSA-PSS signature performance',
           'Median latency (ms)',log=True)
    print(f'Figures saved in {args.out.resolve()}')


if __name__ == '__main__':
    main()
