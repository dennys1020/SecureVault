package securevault.nucleo.seguridad;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.regex.Pattern;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import securevault.comun.CriptoComun;

public final class HashSecreto {

    private static final String ALGORITMO = "PBKDF2WithHmacSHA256";
    private static final String PREFIJO = "pbkdf2_sha256";
    private static final String SEPARADOR = "$";
    private static final String PATRON_SEPARADOR = Pattern.quote(SEPARADOR);
    private static final int ITERACIONES = 120000;
    private static final int BYTES_SAL = 16;
    private static final int BITS_HASH = 256;
    private static final int CANTIDAD_CAMPOS = 4;
    private static final int INDICE_PREFIJO = 0;
    private static final int INDICE_ITERACIONES = 1;
    private static final int INDICE_SAL = 2;
    private static final int INDICE_HASH = 3;
    private static final byte BYTE_CERO = 0;
    private static final String PBKDF2_NO_DISPONIBLE = "PBKDF2 no disponible";

    private HashSecreto() {
    }

    public static String hash(char[] secreto) {
        byte[] sal = CriptoComun.generarBytesAleatorios(BYTES_SAL);
        byte[] hash = derivar(secreto, sal, ITERACIONES);
        return PREFIJO + SEPARADOR + ITERACIONES + SEPARADOR + CriptoComun.aBase64(sal)
                + SEPARADOR + CriptoComun.aBase64(hash);
    }

    public static boolean verificar(char[] secreto, String hashAlmacenado) {
        String[] campos = hashAlmacenado == null ? new String[0] : hashAlmacenado.split(PATRON_SEPARADOR);
        boolean esFormatoValido = campos.length == CANTIDAD_CAMPOS && PREFIJO.equals(campos[INDICE_PREFIJO]);
        boolean esCoincidencia = false;
        if (esFormatoValido) {
            int iteraciones = Integer.parseInt(campos[INDICE_ITERACIONES]);
            byte[] hashEsperado = CriptoComun.desdeBase64(campos[INDICE_HASH]);
            byte[] hashCalculado = derivar(secreto, CriptoComun.desdeBase64(campos[INDICE_SAL]), iteraciones);
            esCoincidencia = CriptoComun.sonIguales(hashEsperado, hashCalculado);
            Arrays.fill(hashCalculado, BYTE_CERO);
        }
        return esCoincidencia;
    }

    private static byte[] derivar(char[] secreto, byte[] sal, int iteraciones) {
        PBEKeySpec especificacionLlave = new PBEKeySpec(secreto, sal, iteraciones, BITS_HASH);
        try {
            return SecretKeyFactory.getInstance(ALGORITMO).generateSecret(especificacionLlave).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(PBKDF2_NO_DISPONIBLE, e);
        } finally {
            especificacionLlave.clearPassword();
        }
    }
}
