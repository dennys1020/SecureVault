package securevault.core.seguridad;

import securevault.comun.Cripto;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Hash de contraseñas y PIN con PBKDF2-HMAC-SHA256 y sal aleatoria.
 * Formato guardado: pbkdf2_sha256$iteraciones$salBase64$hashBase64
 */
public final class HashSecreto {

    private static final String ALGORITMO = "PBKDF2WithHmacSHA256";
    private static final String PREFIJO = "pbkdf2_sha256";
    private static final int ITERACIONES = 120000;
    private static final int BYTES_SAL = 16;
    private static final int BITS_HASH = 256;

    private HashSecreto() {
    }

    public static String generar(char[] secreto) {
        byte[] sal = Cripto.aleatorio(BYTES_SAL);
        byte[] hash = derivar(secreto, sal, ITERACIONES);
        return PREFIJO + "$" + ITERACIONES + "$" + Cripto.b64(sal) + "$" + Cripto.b64(hash);
    }

    public static boolean verificar(char[] secreto, String almacenado) {
        String[] partes = almacenado == null ? new String[0] : almacenado.split("\\$");
        if (partes.length != 4 || !PREFIJO.equals(partes[0])) {
            return false;
        }
        int iteraciones = Integer.parseInt(partes[1]);
        byte[] esperado = Cripto.desdeB64(partes[3]);
        byte[] calculado = derivar(secreto, Cripto.desdeB64(partes[2]), iteraciones);
        boolean coinciden = Cripto.iguales(esperado, calculado);
        Arrays.fill(calculado, (byte) 0);
        return coinciden;
    }

    private static byte[] derivar(char[] secreto, byte[] sal, int iteraciones) {
        PBEKeySpec especificacion = new PBEKeySpec(secreto, sal, iteraciones, BITS_HASH);
        try {
            return SecretKeyFactory.getInstance(ALGORITMO).generateSecret(especificacion).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2 no disponible", e);
        } finally {
            especificacion.clearPassword();
        }
    }
}
