//! Harness CLI for Rust jwt-simple (see docs/cli-protocol.md).
//!
//! jwt-simple only exposes a JWT API: `sign` copies iss/sub/aud/jti from the payload
//! into its own claims (which adds iat/exp/nbf), and `verify` returns the verified
//! claims as JSON.
use jwt_simple::prelude::*;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;

type Res = Result<Option<String>, String>;

fn claims_from_payload(path: &str) -> Result<JWTClaims<NoCustomClaims>, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| format!("payload is not JSON: {e}"))?;
    Ok(claims_from_value(&v))
}

fn claims_from_value(v: &Value) -> JWTClaims<NoCustomClaims> {
    let mut c = Claims::create(Duration::from_days(3650));
    if let Some(s) = v.get("iss").and_then(Value::as_str) { c = c.with_issuer(s); }
    if let Some(s) = v.get("sub").and_then(Value::as_str) { c = c.with_subject(s); }
    if let Some(s) = v.get("aud").and_then(Value::as_str) { c = c.with_audience(s); }
    if let Some(s) = v.get("jti").and_then(Value::as_str) { c = c.with_jwt_id(s); }
    c
}

macro_rules! dispatch {
    ($kp:ty, $pk:ty, $job:expr) => {{
        let job = $job;
        let s = |k: &str| job[k].as_str().unwrap_or_default().to_string();
        let read = |k: &str| fs::read_to_string(s(k)).map_err(|e| e.to_string());
        match job["op"].as_str().unwrap_or("") {
            "keygen" => {
                let kp = <$kp>::generate();
                fs::write(s("out_priv"), kp.to_jwk()).map_err(|e| e.to_string())?;
                fs::write(s("out_pub"), kp.public_key().to_jwk()).map_err(|e| e.to_string())?;
                Ok(None)
            }
            "sign" => {
                let kp = <$kp>::from_jwk(&read("priv")?).map_err(|e| e.to_string())?;
                let tok = kp.sign(claims_from_payload(&s("payload"))?).map_err(|e| e.to_string())?;
                fs::write(s("out"), tok).map_err(|e| e.to_string())?;
                Ok(None)
            }
            "verify" => {
                let pk = <$pk>::from_jwk(&read("pub")?).map_err(|e| e.to_string())?;
                let tok = read("token")?;
                let c = pk.verify_token::<NoCustomClaims>(tok.trim(), None).map_err(|e| e.to_string())?;
                Ok(Some(serde_json::to_string(&c).map_err(|e| e.to_string())?))
            }
            "import_pub" => {
                <$pk>::from_jwk(&read("jwk")?).map_err(|e| e.to_string())?;
                Ok(None)
            }
            "thumbprint" => {
                let pk = <$pk>::from_jwk(&read("jwk")?).map_err(|e| e.to_string())?;
                Ok(Some(pk.jwk_thumbprint()))
            }
            "bench" => {
                // keys parsed once, outside the timed loop; each sign builds fresh claims
                let kp = <$kp>::from_jwk(&read("priv")?).map_err(|e| e.to_string())?;
                let pk = <$pk>::from_jwk(&read("pub")?).map_err(|e| e.to_string())?;
                let payload: Value = serde_json::from_slice(&fs::read(s("payload")).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("payload is not JSON: {e}"))?;
                let warmup = job["warmup"].as_u64().unwrap_or(0);
                let n = job["n"].as_u64().unwrap_or(0) as usize;
                let sign = || -> Result<String, String> {
                    kp.sign(claims_from_value(&payload)).map_err(|e| e.to_string())
                };
                let tok = sign()?;
                let verify = |t: &str| pk.verify_token::<NoCustomClaims>(t, None).map(|_| ()).map_err(|e| e.to_string());
                for _ in 0..warmup {
                    sign()?;
                    verify(&tok)?;
                }
                let (mut sv, mut vv) = (Vec::with_capacity(n), Vec::with_capacity(n));
                for _ in 0..n {
                    let t = std::time::Instant::now();
                    sign()?;
                    sv.push(t.elapsed().as_nanos() as u64);
                }
                for _ in 0..n {
                    let t = std::time::Instant::now();
                    verify(&tok)?;
                    vv.push(t.elapsed().as_nanos() as u64);
                }
                Ok(Some(json!({"sign": sv, "verify": vv}).to_string()))
            }
            op => Err(format!("unknown op {op}")),
        }
    }};
}

fn run(job: &Value) -> Res {
    // thumbprint jobs carry no alg; take it from the JWK
    let alg = match job["alg"].as_str() {
        Some(a) => a.to_string(),
        None => {
            let j: Value = serde_json::from_str(
                &fs::read_to_string(job["jwk"].as_str().unwrap_or_default()).map_err(|e| e.to_string())?,
            ).map_err(|e| e.to_string())?;
            j["alg"].as_str().unwrap_or_default().to_string()
        }
    };
    match alg.as_str() {
        "ML-DSA-44" => dispatch!(MLDSA44KeyPair, MLDSA44PublicKey, job),
        "ML-DSA-65" => dispatch!(MLDSA65KeyPair, MLDSA65PublicKey, job),
        "ML-DSA-87" => dispatch!(MLDSA87KeyPair, MLDSA87PublicKey, job),
        a => Err(format!("unsupported alg {a:?}")),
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
