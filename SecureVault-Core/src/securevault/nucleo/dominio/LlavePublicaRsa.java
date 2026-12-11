package securevault.nucleo.dominio;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import securevault.comun.ValidacionExcepcion;

public final class LlavePublicaRsa {

    private static final int BITS_MINIMOS = 2048;
    private static final int LONGITUD_MAXIMA_TEXTO = 1200;
    private static final String ALGORITMO_LLAVE = "RSA";
    private static final String LLAVE_INVALIDA = "Llave pública inválida";
    private static final String LLAVE_DEMASIADO_CORTA = "La llave RSA debe tener al menos 2048 bits";

    private final PublicKey llavePublica;

    public LlavePublicaRsa(String base64) {
        if (base64 == null || base64.length() > LONGITUD_MAXIMA_TEXTO) {
            throw new ValidacionExcepcion(LLAVE_INVALIDA);
        }
        PublicKey llaveDecodificada;
        try {
            byte[] llaveCodificada = Base64.getDecoder().decode(base64);
            llaveDecodificada = KeyFactory.getInstance(ALGORITMO_LLAVE)
                    .generatePublic(new X509EncodedKeySpec(llaveCodificada));
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            throw new ValidacionExcepcion(LLAVE_INVALIDA);
        }
        if (!(llaveDecodificada instanceof RSAPublicKey)) {
            throw new ValidacionExcepcion(LLAVE_INVALIDA);
        }
        if (((RSAPublicKey) llaveDecodificada).getModulus().bitLength() < BITS_MINIMOS) {
            throw new ValidacionExcepcion(LLAVE_DEMASIADO_CORTA);
        }
        this.llavePublica = llaveDecodificada;
    }

    public PublicKey getLlavePublica() {
        return llavePublica;
    }

    public String aBase64() {
        return Base64.getEncoder().encodeToString(llavePublica.getEncoded());
    }
}
