package securevault.comun;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/** Primitivas criptográficas compartidas: HMAC-SHA256, SHA-256, AES/GCM y Base64. */
public final class Cripto {

    private static final SecureRandom ALEATORIO = new SecureRandom();
    private static final String ALGORITMO_HMAC = "HmacSHA256";
    private static final String ALGORITMO_HASH = "SHA-256";
    private static final String ALGORITMO_AES = "AES";
    private static final String TRANSFORMACION_AES_GCM = "AES/GCM/NoPadding";
    private static final int BYTES_IV = 12;
    private static final int BITS_POR_BYTE = 8;
    private static final int BITS_ETIQUETA = 128;
    private static final int BYTES_ETIQUETA = BITS_ETIQUETA / BITS_POR_BYTE;
    private static final int INICIO = 0;
    private static final char[] DIGITOS_HEXADECIMALES = "0123456789abcdef".toCharArray();
    private static final int DIGITOS_HEX_POR_BYTE = 2;
    private static final int BITS_POR_DIGITO_HEX = 4;
    private static final int MASCARA_DIGITO_HEX = 0x0F;
    private static final int SIGUIENTE_DIGITO = 1;
    private static final String HMAC_NO_DISPONIBLE = "HmacSHA256 no disponible";
    private static final String HASH_NO_DISPONIBLE = "SHA-256 no disponible";
    private static final String NO_SE_PUDO_CIFRAR = "No se pudo cifrar";
    private static final String MENSAJE_ILEGIBLE = "Mensaje ilegible";
    private static final String TEXTO_CIFRADO_CORTO = "texto cifrado demasiado corto";
    private static final String ETIQUETA_NO_COINCIDE = "la etiqueta AES/GCM no coincide";
    private static final String BASE64_INVALIDO = "Dato Base64 inválido";

    private Cripto() {
    }

    public static byte[] hmacSha256(byte[] llave, byte[] datos) {
        try {
            Mac mac = Mac.getInstance(ALGORITMO_HMAC);
            mac.init(new SecretKeySpec(llave, ALGORITMO_HMAC));
            return mac.doFinal(datos);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(HMAC_NO_DISPONIBLE, e);
        }
    }

    /** Deriva una llave distinta por propósito a partir de un mismo secreto (PSK). */
    public static byte[] derivarLlave(byte[] secreto, String proposito) {
        return hmacSha256(secreto, utf8(proposito));
    }

    public static byte[] sha256(byte[] datos) {
        try {
            return MessageDigest.getInstance(ALGORITMO_HASH).digest(datos);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(HASH_NO_DISPONIBLE, e);
        }
    }

    public static String sha256Hex(byte[] datos) {
        return hex(sha256(datos));
    }

    public static String sha256Hex(String texto) {
        return sha256Hex(utf8(texto));
    }

    public static String hex(byte[] datos) {
        char[] salida = new char[datos.length * DIGITOS_HEX_POR_BYTE];
        for (int indice = 0; indice < datos.length; indice++) {
            int posicion = indice * DIGITOS_HEX_POR_BYTE;
            salida[posicion] = DIGITOS_HEXADECIMALES[(datos[indice] >> BITS_POR_DIGITO_HEX) & MASCARA_DIGITO_HEX];
            salida[posicion + SIGUIENTE_DIGITO] = DIGITOS_HEXADECIMALES[datos[indice] & MASCARA_DIGITO_HEX];
        }
        return new String(salida);
    }

    /** Comparación en tiempo constante, para que el tiempo de respuesta no revele cuántos bytes coinciden. */
    public static boolean iguales(byte[] primero, byte[] segundo) {
        return primero != null && segundo != null && MessageDigest.isEqual(primero, segundo);
    }

    public static byte[] aleatorio(int bytes) {
        byte[] salida = new byte[bytes];
        ALEATORIO.nextBytes(salida);
        return salida;
    }

    /** AES/GCM: devuelve IV aleatorio (12 bytes) seguido del texto cifrado con su etiqueta. */
    public static byte[] cifrarAesGcm(byte[] llave, byte[] claro, byte[] datosAsociados) {
        byte[] iv = aleatorio(BYTES_IV);
        try {
            Cipher cifrador = crearCifradorGcm(Cipher.ENCRYPT_MODE, llave, new GCMParameterSpec(BITS_ETIQUETA, iv));
            cifrador.updateAAD(datosAsociados);
            return concatenar(iv, cifrador.doFinal(claro));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(NO_SE_PUDO_CIFRAR, e);
        }
    }

    /** Lanza ExcepcionSeguridad si el texto es demasiado corto o si la etiqueta GCM no coincide (dato alterado). */
    public static byte[] descifrarAesGcm(byte[] llave, byte[] ivYCifrado, byte[] datosAsociados) {
        if (ivYCifrado == null || ivYCifrado.length < BYTES_IV + BYTES_ETIQUETA) {
            throw new ExcepcionSeguridad(MENSAJE_ILEGIBLE, TEXTO_CIFRADO_CORTO);
        }
        try {
            GCMParameterSpec parametros = new GCMParameterSpec(BITS_ETIQUETA, ivYCifrado, INICIO, BYTES_IV);
            Cipher cifrador = crearCifradorGcm(Cipher.DECRYPT_MODE, llave, parametros);
            cifrador.updateAAD(datosAsociados);
            return cifrador.doFinal(ivYCifrado, BYTES_IV, ivYCifrado.length - BYTES_IV);
        } catch (GeneralSecurityException e) {
            throw new ExcepcionSeguridad(MENSAJE_ILEGIBLE, ETIQUETA_NO_COINCIDE);
        }
    }

    public static String b64(byte[] datos) {
        return Base64.getEncoder().encodeToString(datos);
    }

    public static byte[] desdeB64(String texto) {
        try {
            return Base64.getDecoder().decode(texto);
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new ExcepcionValidacion(BASE64_INVALIDO);
        }
    }

    public static String b64Url(byte[] datos) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(datos);
    }

    public static byte[] utf8(String texto) {
        return texto.getBytes(StandardCharsets.UTF_8);
    }

    private static Cipher crearCifradorGcm(int modo, byte[] llave, GCMParameterSpec parametros)
            throws GeneralSecurityException {
        Cipher cifrador = Cipher.getInstance(TRANSFORMACION_AES_GCM);
        cifrador.init(modo, new SecretKeySpec(llave, ALGORITMO_AES), parametros);
        return cifrador;
    }

    private static byte[] concatenar(byte[] primero, byte[] segundo) {
        byte[] resultado = new byte[primero.length + segundo.length];
        System.arraycopy(primero, INICIO, resultado, INICIO, primero.length);
        System.arraycopy(segundo, INICIO, resultado, primero.length, segundo.length);
        return resultado;
    }
}
