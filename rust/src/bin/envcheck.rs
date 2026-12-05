//! Smoke check: jwt-simple ML-DSA JWTs, and a coset COSE_Sign1 signed through
//! the RustCrypto ml-dsa crate (adapter: coset carries no crypto of its own).
use coset::{iana, CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder};
use jwt_simple::prelude::*;
use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{MlDsa65, Seed, SigningKey};

fn main() {
    let claims = || Claims::create(Duration::from_mins(5)).with_subject("env-check");
    let t44 = MLDSA44KeyPair::generate();
    let t65 = MLDSA65KeyPair::generate();
    let t87 = MLDSA87KeyPair::generate();
    let rows = [
        ("ML-DSA-44", t44.sign(claims()).unwrap(), t44.public_key().verify_token::<NoCustomClaims>(&t44.sign(claims()).unwrap(), None).is_ok()),
        ("ML-DSA-65", t65.sign(claims()).unwrap(), t65.public_key().verify_token::<NoCustomClaims>(&t65.sign(claims()).unwrap(), None).is_ok()),
        ("ML-DSA-87", t87.sign(claims()).unwrap(), t87.public_key().verify_token::<NoCustomClaims>(&t87.sign(claims()).unwrap(), None).is_ok()),
    ];
    for (name, tok, ok) in rows {
        println!("rust jwt-simple {name} token={} verify={ok}", tok.len());
    }

    let mut seed_bytes = [0u8; 32];
    getrandom(&mut seed_bytes);
    let seed: Seed = seed_bytes.into();
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let vk = sk.verifying_key();
    let protected = HeaderBuilder::new().algorithm(iana::Algorithm::ML_DSA_65).build();
    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(b"env-check".to_vec())
        .create_signature(b"", |tbs| Signer::sign(&sk, tbs).encode().to_vec())
        .build();
    let bytes = sign1.to_vec().unwrap();
    let back = CoseSign1::from_slice(&bytes).unwrap();
    let ok = back
        .verify_signature(b"", |sig, tbs| {
            let s = ml_dsa::Signature::<MlDsa65>::try_from(sig).map_err(|_| ())?;
            vk.verify(tbs, &s).map_err(|_| ())
        })
        .is_ok();
    println!("rust coset+ml-dsa ML-DSA-65 sign1={} verify={ok}", bytes.len());
}

fn getrandom(buf: &mut [u8]) {
    use std::io::Read;
    std::fs::File::open("/dev/urandom").unwrap().read_exact(buf).unwrap();
}
