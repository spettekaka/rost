use core::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rost_core::random::{
    KernelCsprng, Rng,
    chacha20::{ChaCha20Csprng, chacha20_block},
};

const TEST_SEED: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

const TEST_KEY: [u32; 8] = [
    0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c, 0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c,
];

fn seeded_csprng() -> ChaCha20Csprng {
    let mut csprng = ChaCha20Csprng::unseeded();
    csprng.seed(black_box(&TEST_SEED));
    csprng
}

fn bench_chacha20_block(c: &mut Criterion) {
    let mut group = c.benchmark_group("chacha20_block");
    group.throughput(Throughput::Bytes(64));

    let mut cntr = 0u64;
    let nonce = [0x4a00_0000u32, 0x0000_0000u32];
    group.bench_function("single_block_64B", |b| {
        b.iter(|| {
            cntr = cntr.wrapping_add(1);
            black_box(chacha20_block(
                black_box(&TEST_KEY),
                black_box(cntr),
                black_box(nonce),
            ))
        })
    });

    group.finish();
}

fn bench_fill_bytes(c: &mut Criterion) {
    let mut group = c.benchmark_group("chacha20_fill_bytes");

    for &size in &[32usize, 64, 256, 1024, 4096, 65536] {
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, &sz| {
            let mut csprng = seeded_csprng();
            let mut buf = vec![0u8; sz];
            b.iter(|| {
                csprng.fill_bytes(black_box(&mut buf));
                black_box(&buf);
            });
        });
    }

    group.finish();
}

fn bench_csprng_ops(c: &mut Criterion) {
    let mut group = c.benchmark_group("chacha20_csprng_ops");

    group.throughput(Throughput::Bytes(32));
    group.bench_function("fast_key_erasure_32B", |b| {
        let mut csprng = seeded_csprng();
        b.iter(|| black_box(csprng.fast_key_erasure()));
    });

    group.bench_function("seed_32B", |b| {
        let mut csprng = seeded_csprng();
        b.iter(|| csprng.seed(black_box(&TEST_SEED)));
    });

    group.throughput(Throughput::Bytes(1));
    group.bench_function("rng_next_u8", |b| {
        let mut csprng = seeded_csprng();
        b.iter(|| black_box(csprng.next_u8()));
    });

    group.throughput(Throughput::Bytes(8));
    group.bench_function("rng_get_random_u64", |b| {
        let mut csprng = seeded_csprng();
        b.iter(|| black_box(csprng.get_random::<u64>()));
    });

    group.throughput(Throughput::Bytes(256));
    group.bench_function("rng_fill_256B", |b| {
        let mut csprng = seeded_csprng();
        let mut buf = [0u8; 256];
        b.iter(|| {
            csprng.fill::<u8>(black_box(&mut buf));
            black_box(&buf);
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_chacha20_block,
    bench_fill_bytes,
    bench_csprng_ops
);
criterion_main!(benches);
