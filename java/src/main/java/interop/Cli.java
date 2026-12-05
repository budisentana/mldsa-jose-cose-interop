package interop;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.Requirement;
import com.nimbusds.jose.crypto.impl.CriticalHeaderParamsDeferral;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;

import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Harness CLI for Java (see docs/cli-protocol.md).
 *
 * Nimbus JOSE+JWT 10.11 has no ML-DSA algorithm and cannot parse AKP keys, so this is an
 * adapter: Nimbus does the JWS serialisation through custom {@link JWSSigner} /
 * {@link JWSVerifier} classes, Bouncy Castle 1.87 does ML-DSA, and AKP JWKs are parsed here.
 */
public final class Cli {

    static MLDSAParameters params(String alg) {
        switch (alg) {
            case "ML-DSA-44": return MLDSAParameters.ml_dsa_44;
            case "ML-DSA-65": return MLDSAParameters.ml_dsa_65;
            case "ML-DSA-87": return MLDSAParameters.ml_dsa_87;
            default: throw new IllegalArgumentException("unsupported alg " + alg);
        }
    }

    static JWSAlgorithm jwsAlg(String alg) {
        params(alg);
        return new JWSAlgorithm(alg, Requirement.OPTIONAL);
    }

    /** JWS signer adapter: ML-DSA with an empty context string, as RFC 9964 requires. */
    static final class MLDSAJWSSigner implements JWSSigner {
        private final MLDSAPrivateKeyParameters key;
        private final JWSAlgorithm alg;
        private final JCAContext jca = new JCAContext();

        MLDSAJWSSigner(MLDSAPrivateKeyParameters key, JWSAlgorithm alg) {
            this.key = key;
            this.alg = alg;
        }

        @Override public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
            if (!alg.equals(header.getAlgorithm())) throw new JOSEException("alg mismatch");
            MLDSASigner s = new MLDSASigner();
            s.init(true, key);
            s.update(signingInput, 0, signingInput.length);
            try {
                return Base64URL.encode(s.generateSignature());
            } catch (CryptoException e) {
                throw new JOSEException(e.getMessage(), e);
            }
        }
        @Override public Set<JWSAlgorithm> supportedJWSAlgorithms() { return Set.of(alg); }
        @Override public JCAContext getJCAContext() { return jca; }
    }

    /**
     * JWS verifier adapter. Nimbus leaves "crit" processing to each verifier, so the adapter
     * uses Nimbus's CriticalHeaderParamsDeferral like the built-in verifiers do.
     */
    static final class MLDSAJWSVerifier implements JWSVerifier {
        private final MLDSAPublicKeyParameters key;
        private final JWSAlgorithm alg;
        private final JCAContext jca = new JCAContext();
        private final CriticalHeaderParamsDeferral crit = new CriticalHeaderParamsDeferral();

        MLDSAJWSVerifier(MLDSAPublicKeyParameters key, JWSAlgorithm alg) {
            this.key = key;
            this.alg = alg;
        }

        @Override public boolean verify(JWSHeader header, byte[] signingInput, Base64URL signature)
                throws JOSEException {
            if (!alg.equals(header.getAlgorithm())) throw new JOSEException("alg not accepted: " + header.getAlgorithm());
            if (!crit.headerPasses(header)) {
                throw new JOSEException("unsupported critical header parameter(s): " + header.getCriticalParams());
            }
            MLDSASigner v = new MLDSASigner();
            v.init(false, key);
            v.update(signingInput, 0, signingInput.length);
            return v.verifySignature(signature.decode());
        }
        @Override public Set<JWSAlgorithm> supportedJWSAlgorithms() { return Set.of(alg); }
        @Override public JCAContext getJCAContext() { return jca; }
    }

    // ---- AKP JWK handling (adapter) ----

    static Map<String, Object> readJson(String path) throws Exception {
        return JSONObjectUtils.parse(Files.readString(Path.of(path)));
    }

    static void checkAkp(Map<String, Object> jwk, String alg) {
        if (!"AKP".equals(jwk.get("kty"))) throw new IllegalArgumentException("kty is not AKP: " + jwk.get("kty"));
        Object a = jwk.get("alg");
        if (a == null) throw new IllegalArgumentException("AKP key without alg");
        if (alg != null && !alg.equals(a)) throw new IllegalArgumentException("key alg " + a + " != " + alg);
        if (jwk.get("pub") == null) throw new IllegalArgumentException("AKP key without pub");
    }

    static MLDSAPublicKeyParameters publicKey(Map<String, Object> jwk, String alg) {
        checkAkp(jwk, alg);
        byte[] pub = new Base64URL((String) jwk.get("pub")).decode();
        return new MLDSAPublicKeyParameters(params((String) jwk.get("alg")), pub);
    }

    static MLDSAPrivateKeyParameters privateKey(Map<String, Object> jwk, String alg) {
        checkAkp(jwk, alg);
        if (jwk.get("priv") == null) throw new IllegalArgumentException("AKP key without priv");
        byte[] seed = new Base64URL((String) jwk.get("priv")).decode();
        if (seed.length != 32) throw new IllegalArgumentException("priv is " + seed.length + " bytes, expected 32-byte seed");
        MLDSAPrivateKeyParameters sk = new MLDSAPrivateKeyParameters(params((String) jwk.get("alg")), seed);
        byte[] pub = new Base64URL((String) jwk.get("pub")).decode();
        if (!Arrays.equals(pub, sk.getPublicKeyParameters().getEncoded())) {
            throw new IllegalArgumentException("pub does not match the key derived from priv");
        }
        return sk;
    }

    static String thumbprint(Map<String, Object> jwk) throws Exception {
        checkAkp(jwk, null);
        // RFC 7638 members for AKP (RFC 9964 Section 6): alg, kty, pub in lexicographic order
        String canon = "{\"alg\":\"" + jwk.get("alg") + "\",\"kty\":\"AKP\",\"pub\":\"" + jwk.get("pub") + "\"}";
        byte[] d = MessageDigest.getInstance("SHA-256").digest(canon.getBytes(StandardCharsets.UTF_8));
        return Base64URL.encode(d).toString();
    }

    // ---- ops ----

    static String run(Map<String, Object> job) throws Exception {
        String op = (String) job.get("op");
        String alg = (String) job.get("alg");
        switch (op) {
            case "keygen": {
                byte[] seed = new byte[32];
                new SecureRandom().nextBytes(seed);
                MLDSAPrivateKeyParameters sk = new MLDSAPrivateKeyParameters(params(alg), seed);
                String pub = Base64URL.encode(sk.getPublicKeyParameters().getEncoded()).toString();
                Map<String, Object> pubJwk = new LinkedHashMap<>();
                pubJwk.put("kty", "AKP");
                pubJwk.put("alg", alg);
                pubJwk.put("pub", pub);
                Map<String, Object> privJwk = new LinkedHashMap<>(pubJwk);
                privJwk.put("priv", Base64URL.encode(seed).toString());
                Files.writeString(Path.of((String) job.get("out_priv")), JSONObjectUtils.toJSONString(privJwk));
                Files.writeString(Path.of((String) job.get("out_pub")), JSONObjectUtils.toJSONString(pubJwk));
                return null;
            }
            case "sign": {
                MLDSAPrivateKeyParameters sk = privateKey(readJson((String) job.get("priv")), alg);
                byte[] payload = Files.readAllBytes(Path.of((String) job.get("payload")));
                JWSAlgorithm a = jwsAlg(alg);
                JWSObject obj = new JWSObject(new JWSHeader.Builder(a).type(JOSEObjectType.JWT).build(), new Payload(payload));
                obj.sign(new MLDSAJWSSigner(sk, a));
                Files.writeString(Path.of((String) job.get("out")), obj.serialize());
                return null;
            }
            case "verify": {
                MLDSAPublicKeyParameters pk = publicKey(readJson((String) job.get("pub")), alg);
                JWSObject obj = JWSObject.parse(Files.readString(Path.of((String) job.get("token"))).trim());
                if (!obj.verify(new MLDSAJWSVerifier(pk, jwsAlg(alg)))) throw new JOSEException("invalid signature");
                return new String(obj.getPayload().toBytes(), StandardCharsets.UTF_8);
            }
            case "import_pub": {
                String text = Files.readString(Path.of((String) job.get("jwk")));
                String nimbus;
                try {
                    JWK.parse(text);
                    nimbus = "nimbus JWK.parse: ok";
                } catch (Exception e) {
                    nimbus = "nimbus JWK.parse: " + e.getClass().getSimpleName() + ": " + e.getMessage();
                }
                Map<String, Object> jwk = JSONObjectUtils.parse(text);
                if (jwk.containsKey("priv")) throw new IllegalArgumentException("public JWK contains priv");
                publicKey(jwk, alg);
                return nimbus;
            }
            case "thumbprint":
                return thumbprint(readJson((String) job.get("jwk")));
            case "bench":
                return bench(job, alg);
            default:
                throw new IllegalArgumentException("unknown op " + op);
        }
    }

    /** Times sign and verify in-process; keys are parsed once, outside the timed loop. */
    static String bench(Map<String, Object> job, String alg) throws Exception {
        MLDSAPrivateKeyParameters sk = privateKey(readJson((String) job.get("priv")), alg);
        MLDSAPublicKeyParameters pk = publicKey(readJson((String) job.get("pub")), alg);
        byte[] payload = Files.readAllBytes(Path.of((String) job.get("payload")));
        JWSAlgorithm a = jwsAlg(alg);
        JWSHeader header = new JWSHeader.Builder(a).type(JOSEObjectType.JWT).build();
        MLDSAJWSSigner signer = new MLDSAJWSSigner(sk, a);
        MLDSAJWSVerifier verifier = new MLDSAJWSVerifier(pk, a);
        int warmup = ((Number) job.get("warmup")).intValue();
        int n = ((Number) job.get("n")).intValue();
        String tok = signOnce(header, payload, signer);
        for (int i = 0; i < warmup; i++) {
            signOnce(header, payload, signer);
            verifyOnce(tok, verifier);
        }
        long[] sv = new long[n];
        long[] vv = new long[n];
        for (int i = 0; i < n; i++) {
            long t = System.nanoTime();
            signOnce(header, payload, signer);
            sv[i] = System.nanoTime() - t;
        }
        for (int i = 0; i < n; i++) {
            long t = System.nanoTime();
            verifyOnce(tok, verifier);
            vv[i] = System.nanoTime() - t;
        }
        return "{\"sign\":" + Arrays.toString(sv).replace(" ", "") + ",\"verify\":" + Arrays.toString(vv).replace(" ", "") + "}";
    }

    static String signOnce(JWSHeader header, byte[] payload, JWSSigner signer) throws JOSEException {
        JWSObject obj = new JWSObject(header, new Payload(payload));
        obj.sign(signer);
        return obj.serialize();
    }

    static void verifyOnce(String tok, JWSVerifier verifier) throws Exception {
        if (!JWSObject.parse(tok).verify(verifier)) throw new JOSEException("invalid signature");
    }

    public static void main(String[] args) throws Exception {
        @SuppressWarnings("unchecked")
        List<Object> jobs = (List<Object>) (Object) JSONObjectUtils.getJSONArray(readJson(args[0]), "jobs");
        try (BufferedWriter w = Files.newBufferedWriter(Path.of(args[1]))) {
            for (Object o : jobs) {
                @SuppressWarnings("unchecked")
                Map<String, Object> job = (Map<String, Object>) o;
                Map<String, Object> res = new LinkedHashMap<>();
                res.put("id", job.get("id"));
                try {
                    String v = run(job);
                    res.put("ok", true);
                    res.put("error", null);
                    res.put("value", v);
                } catch (Exception e) {
                    res.put("ok", false);
                    res.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
                    res.put("value", null);
                }
                w.write(JSONObjectUtils.toJSONString(res));
                w.newLine();
            }
        }
    }
}
