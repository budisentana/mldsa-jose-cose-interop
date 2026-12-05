package interop;

import com.nimbusds.jose.JWSAlgorithm;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/** Smoke check: Bouncy Castle ML-DSA from a 32-byte seed, and whether Nimbus knows the ML-DSA alg names. */
public class EnvCheck {
    public static void main(String[] args) throws Exception {
        MLDSAParameters[] sets = {MLDSAParameters.ml_dsa_44, MLDSAParameters.ml_dsa_65, MLDSAParameters.ml_dsa_87};
        String[] names = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
        byte[] msg = "env-check".getBytes(StandardCharsets.US_ASCII);
        for (int i = 0; i < sets.length; i++) {
            byte[] seed = new byte[32];
            new SecureRandom().nextBytes(seed);
            MLDSAPrivateKeyParameters sk = new MLDSAPrivateKeyParameters(sets[i], seed);
            MLDSAPublicKeyParameters pk = sk.getPublicKeyParameters();
            MLDSASigner s = new MLDSASigner();
            s.init(true, sk);
            s.update(msg, 0, msg.length);
            byte[] sig = s.generateSignature();
            MLDSASigner v = new MLDSASigner();
            v.init(false, pk);
            v.update(msg, 0, msg.length);
            boolean nimbusKnows = JWSAlgorithm.Family.SIGNATURE.contains(JWSAlgorithm.parse(names[i]));
            System.out.printf("java bc-1.87 %s pub=%d sig=%d verify=%b nimbus-native=%b%n",
                    names[i], pk.getEncoded().length, sig.length, v.verifySignature(sig), nimbusKnows);
        }
    }
}
