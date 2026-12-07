package securevault.core.dominio;

import securevault.comun.ExcepcionValidacion;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/** Primitiva de dominio: llave pública RSA de al menos 2048 bits, en X.509 codificado en Base64. */
public final class LlavePublicaRsa {

    private static final int BITS_MINIMOS = 2048;
    private static final int LONGITUD_MAXIMA_TEXTO = 1200;

    private final PublicKey llave;

    public LlavePublicaRsa(String base64) {
        if (base64 == null || base64.length() > LONGITUD_MAXIMA_TEXTO) {
            throw new ExcepcionValidacion("Llave pública inválida");
        }
        try {
            byte[] codificada = Base64.getDecoder().decode(base64);
            PublicKey leida = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(codificada));
            if (((RSAPublicKey) leida).getModulus().bitLength() < BITS_MINIMOS) {
                throw new ExcepcionValidacion("La llave RSA debe tener al menos 2048 bits");
            }
            this.llave = leida;
        } catch (IllegalArgumentException | GeneralSecurityException | ClassCastException e) {
            throw new ExcepcionValidacion("Llave pública inválida");
        }
    }

    public PublicKey llave() {
        return llave;
    }

    public String base64() {
        return Base64.getEncoder().encodeToString(llave.getEncoded());
    }
}
