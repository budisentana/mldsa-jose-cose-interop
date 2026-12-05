//! COSE harness CLI for coset + RustCrypto ml-dsa (see docs/cli-protocol.md).
//!
//! coset 0.4.2 knows the ML-DSA algorithm values and the AKP key type but carries no
//! cryptography: callers supply signing and verification closures. This CLI does that with
//! the RustCrypto `ml-dsa` crate. coset also leaves `crit` processing to the caller.
use coset::{
    iana, Algorithm, CborSerializable, CoseKey, CoseKeyBuilder, CoseSign1, CoseSign1Builder,
    HeaderBuilder, KeyType, Label, MlDsaVariant, TaggedCborSerializable,
};
use ml_dsa::signature::{Keypair, Signer};
use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, Seed, Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};

const PUB: i64 = -1;
const PRIV: i64 = -2;

fn variant(alg: &str) -> Result<(MlDsaVariant, iana::Algorithm), String> {
    match alg {
        "ML-DSA-44" => Ok((MlDsaVariant::MlDsa44, iana::Algorithm::ML_DSA_44)),
        "ML-DSA-65" => Ok((MlDsaVariant::MlDsa65, iana::Algorithm::ML_DSA_65)),
        "ML-DSA-87" => Ok((MlDsaVariant::MlDsa87, iana::Algorithm::ML_DSA_87)),
        a => Err(format!("unsupported alg {a:?}")),
    }
}

fn param(k: &CoseKey, label: i64) -> Option<Vec<u8>> {
    k.params.iter().find_map(|(l, v)| match (l, v) {
        (Label::Int(i), ciborium::Value::Bytes(b)) if *i == label => Some(b.clone()),
        _ => None,
    })
}

fn read_key(path: &str, want: iana::Algorithm) -> Result<CoseKey, String> {
    let k = CoseKey::from_slice(&fs::read(path).map_err(|e| e.to_string())?).map_err(|e| format!("COSE_Key: {e:?}"))?;
    if k.kty != KeyType::Assigned(iana::KeyType::AKP) {
        return Err(format!("not an AKP COSE_Key (kty={:?})", k.kty));
    }
    match &k.alg {
        None => return Err("AKP COSE_Key without alg".into()),
        Some(a) if *a != Algorithm::Assigned(want) => return Err(format!("key alg {a:?} != {want:?}")),
        _ => {}
    }
    if param(&k, PUB).is_none() {
        return Err("AKP COSE_Key without pub".into());
    }
    Ok(k)
}

fn decode_message(bytes: &[u8]) -> Result<CoseSign1, String> {
    // Tagged form first; only fall back to the untagged form if the input is not tag 18.
    match CoseSign1::from_tagged_slice(bytes) {
        Ok(m) => Ok(m),
        Err(tagged_err) if bytes.first() == Some(&0xd2) => Err(format!("COSE_Sign1: {tagged_err:?}")),
        Err(_) => CoseSign1::from_slice(bytes).map_err(|e| format!("COSE_Sign1: {e:?}")),
    }
}

fn urandom32() -> [u8; 32] {
    let mut b = [0u8; 32];
    fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
    b
}

macro_rules! ops {
    ($p:ty, $job:expr, $var:expr, $alg:expr) => {{
        let job = $job;
        let s = |k: &str| job[k].as_str().unwrap_or_default().to_string();
        let w = |k: &str, b: Vec<u8>| fs::write(s(k), b).map_err(|e| e.to_string());
        let signing_key = |k: &CoseKey| -> Result<SigningKey<$p>, String> {
            let seed = param(k, PRIV).ok_or("AKP COSE_Key without priv")?;
            let seed = Seed::try_from(seed.as_slice()).map_err(|_| format!("priv is {} bytes, expected 32-byte seed", seed.len()))?;
            let sk = SigningKey::<$p>::from_seed(&seed);
            if sk.verifying_key().encode().as_slice() != param(k, PUB).unwrap().as_slice() {
                return Err("pub does not match the key derived from priv".into());
            }
            Ok(sk)
        };
        let verifying_key = |k: &CoseKey| -> Result<VerifyingKey<$p>, String> {
            let pub_ = param(k, PUB).unwrap();
            let enc = EncodedVerifyingKey::<$p>::try_from(pub_.as_slice())
                .map_err(|_| format!("public key is {} bytes, wrong length for {:?}", pub_.len(), $alg))?;
            Ok(VerifyingKey::<$p>::decode(&enc))
        };
        match job["op"].as_str().unwrap_or("") {
            "keygen" => {
                let seed = urandom32();
                let sk = SigningKey::<$p>::from_seed(&Seed::from(seed));
                let pubk = CoseKeyBuilder::new_mldsa_pub_key($var, sk.verifying_key().encode().to_vec()).build();
                let mut privk = pubk.clone();
                privk.params.push((Label::Int(PRIV), ciborium::Value::Bytes(seed.to_vec())));
                w("out_pub", pubk.to_vec().map_err(|e| format!("{e:?}"))?)?;
                w("out_priv", privk.to_vec().map_err(|e| format!("{e:?}"))?)?;
                Ok(None)
            }
            "sign" => {
                let sk = signing_key(&read_key(&s("priv"), $alg)?)?;
                let payload = fs::read(s("payload")).map_err(|e| e.to_string())?;
                let msg = CoseSign1Builder::new()
                    .protected(HeaderBuilder::new().algorithm($alg).build())
                    .payload(payload)
                    .create_signature(b"", |tbs| Signer::sign(&sk, tbs).encode().to_vec())
                    .build();
                w("out", msg.to_tagged_vec().map_err(|e| format!("{e:?}"))?)?;
                Ok(None)
            }
            "verify" => {
                let vk = verifying_key(&read_key(&s("pub"), $alg)?)?;
                let msg = decode_message(&fs::read(s("token")).map_err(|e| e.to_string())?)?;
                if msg.protected.header.alg != Some(Algorithm::Assigned($alg)) {
                    return Err(format!("protected alg {:?} not accepted", msg.protected.header.alg));
                }
                if !msg.protected.header.crit.is_empty() {
                    return Err(format!("unsupported critical header parameter(s) {:?}", msg.protected.header.crit));
                }
                msg.verify_signature(b"", |sig, tbs| {
                    let sig = Signature::<$p>::try_from(sig).map_err(|_| "malformed signature".to_string())?;
                    use ml_dsa::signature::Verifier;
                    vk.verify(tbs, &sig).map_err(|_| "signature verification failed".to_string())
                })?;
                Ok(Some(msg.payload.map(hex).unwrap_or_default()))
            }
            "import_pub" => {
                let k = read_key(&s("key"), $alg)?;
                if param(&k, PRIV).is_some() {
                    return Err("public COSE_Key contains priv".into());
                }
                verifying_key(&k)?;
                Ok(None)
            }
            op => Err(format!("unknown op {op}")),
        }
    }};
}

fn hex(b: Vec<u8>) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn run(job: &Value) -> Result<Option<String>, String> {
    let (var, alg) = variant(job["alg"].as_str().unwrap_or_default())?;
    match var {
        MlDsaVariant::MlDsa44 => ops!(MlDsa44, job, var, alg),
        MlDsaVariant::MlDsa65 => ops!(MlDsa65, job, var, alg),
        MlDsaVariant::MlDsa87 => ops!(MlDsa87, job, var, alg),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let jobs: Value = serde_json::from_str(&fs::read_to_string(&args[1]).unwrap()).unwrap();
    let mut out = fs::File::create(&args[2]).unwrap();
    for job in jobs["jobs"].as_array().unwrap() {
        let r = std::panic::catch_unwind(|| run(job)).unwrap_or_else(|_| Err("panic".into()));
        let line = match r {
            Ok(v) => json!({"id": job["id"], "ok": true, "error": null, "value": v}),
            Err(e) => json!({"id": job["id"], "ok": false, "error": e, "value": null}),
        };
        writeln!(out, "{line}").unwrap();
    }
}
