// Benchmarks are not built by the MSRV CI job (it runs `cargo check --lib`).
#![allow(clippy::incompatible_msrv)]

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer};

fn pem(c: &mut Criterion) {
    for count in [3, 512] {
        let pem = pems("CERTIFICATE", CERTIFICATE_LEN, count);
        assert_eq!(
            CertificateDer::pem_slice_iter(&pem)
                .map(|cert| cert.unwrap().len())
                .collect::<Vec<_>>(),
            vec![CERTIFICATE_LEN; count]
        );

        let mut group = c.benchmark_group(format!("{count}_certs"));
        group.throughput(Throughput::Bytes(pem.len() as u64));

        group.bench_function("slice", |b| {
            b.iter(|| {
                for cert in CertificateDer::pem_slice_iter(black_box(&pem)) {
                    black_box(cert.unwrap());
                }
            })
        });

        group.bench_function("reader", |b| {
            b.iter(|| {
                for cert in CertificateDer::pem_reader_iter(black_box(pem.as_slice())) {
                    black_box(cert.unwrap());
                }
            })
        });

        group.finish();
    }

    let pem = pems("X509 CRL", CRL_LEN, 1);
    assert_eq!(
        CertificateRevocationListDer::pem_slice_iter(&pem)
            .map(|crl| crl.unwrap().len())
            .collect::<Vec<_>>(),
        vec![CRL_LEN]
    );

    let mut group = c.benchmark_group("big_crl");
    group.throughput(Throughput::Bytes(pem.len() as u64));

    group.bench_function("slice", |b| {
        b.iter(|| {
            for crl in CertificateRevocationListDer::pem_slice_iter(black_box(&pem)) {
                black_box(crl.unwrap());
            }
        })
    });

    group.bench_function("reader", |b| {
        b.iter(|| {
            for crl in CertificateRevocationListDer::pem_reader_iter(black_box(pem.as_slice())) {
                black_box(crl.unwrap());
            }
        })
    });

    group.finish();
}

/// Returns a PEM file of `count` `typ` sections each of `each_len` bytes.
///
/// The contents are a repeating 0..=255 pattern, not valid structures: the PEM
/// parser does not look inside them.
fn pems(typ: &str, each_len: usize, count: usize) -> Vec<u8> {
    let der = (0..=255).cycle().take(each_len).collect::<Vec<u8>>();
    let base64 = base64_encode(&der);

    let mut section = format!("-----BEGIN {typ}-----\n").into_bytes();
    for line in base64.chunks(64) {
        section.extend_from_slice(line);
        section.push(b'\n');
    }
    section.extend_from_slice(format!("-----END {typ}-----\n").as_bytes());
    section.repeat(count)
}

/// Encodes `input` as base64, with padding.
fn base64_encode(input: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut output = Vec::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let mut bytes = [0; 4];
        bytes[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(bytes);

        let mut encoded = [18, 12, 6, 0].map(|shift| ALPHABET[(bits >> shift) as usize & 0x3f]);
        encoded[chunk.len() + 1..].fill(b'=');
        output.extend_from_slice(&encoded);
    }
    output
}

/// Length of a typical certificate's DER encoding.
const CERTIFICATE_LEN: usize = 3072;

/// Length of a typical CRL's DER encoding.
const CRL_LEN: usize = 32 * 1024 * 1024;

criterion_group!(benches, pem);
criterion_main!(benches);
