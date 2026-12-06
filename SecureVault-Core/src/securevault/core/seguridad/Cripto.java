package securevault.core.seguridad;

import securevault.core.dominio.ExcepcionValidacion;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/** Primitivas criptográficas del servidor: HMAC-SHA256, SHA-256, AES/GCM y Base64. */
public final class Cripto {

    private static final SecureRandom ALEATORIO = new SecureRandom();
    private static final int BYTES_IV = 12;
    private static final int BITS_ETIQUETA = 128;
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private Cripto() {
    }

    public static byte[] hmacSha256(byte[] llave, byte[] datos) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(llave, "HmacSHA256"));
            return mac.doFinal(datos);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 no disponible", e);
        }
    }

    /** Deriva una llave distinta por propósito a partir de un mismo secreto (PSK). */
    public static byte[] derivarLlave(byte[] secreto, String proposito) {
        return hmacSha256(secreto, utf8(proposito));
    }

    public static byte[] sha256(byte[] datos) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(datos);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 no disponible", e);
        }
    }

    public static String sha256Hex(byte[] datos) {
        return hex(sha256(datos));
    }

    public static String sha256Hex(String texto) {
        return sha256Hex(utf8(texto));
    }

    public static String hex(byte[] datos) {
        char[] salida = new char[datos.length * 2];
        for (int i = 0; i < datos.length; i++) {
            salida[i * 2] = HEX[(datos[i] >> 4) & 0x0F];
            salida[i * 2 + 1] = HEX[datos[i] & 0x0F];
        }
        return new String(salida);
    }

    /** Comparación en tiempo constante, para que el tiempo de respuesta no revele cuántos bytes coinciden. */
    public static boolean iguales(byte[] a, byte[] b) {
        return a != null && b != null && MessageDigest.isEqual(a, b);
    }

    public static byte[] aleatorio(int bytes) {
        byte[] salida = new byte[bytes];
        ALEATORIO.nextBytes(salida);
        return salida;
    }

    /** AES/GCM: devuelve IV (12 bytes) seguido del texto cifrado con su etiqueta. */
    public static byte[] cifrarAesGcm(byte[] llave, byte[] claro, byte[] datosAsociados) {
        try {
            byte[] iv = aleatorio(BYTES_IV);
            Cipher cifrador = Cipher.getInstance("AES/GCM/NoPadding");
            cifrador.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(llave, "AES"), new GCMParameterSpec(BITS_ETIQUETA, iv));
            cifrador.updateAAD(datosAsociados);
            byte[] cifrado = cifrador.doFinal(claro);
            byte[] salida = new byte[iv.length + cifrado.length];
            System.arraycopy(iv, 0, salida, 0, iv.length);
            System.arraycopy(cifrado, 0, salida, iv.length, cifrado.length);
            return salida;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("No se pudo cifrar", e);
        }
    }

    public static byte[] descifrarAesGcm(byte[] llave, byte[] ivYCifrado, byte[] datosAsociados) {
        if (ivYCifrado == null || ivYCifrado.length < BYTES_IV + BITS_ETIQUETA / 8) {
            throw new ExcepcionSeguridad("Mensaje ilegible", "texto cifrado demasiado corto");
        }
        try {
            Cipher cifrador = Cipher.getInstance("AES/GCM/NoPadding");
            cifrador.init(Cipher.DECRYPT_MODE, new SecretKeySpec(llave, "AES"),
                    new GCMParameterSpec(BITS_ETIQUETA, ivYCifrado, 0, BYTES_IV));
            cifrador.updateAAD(datosAsociados);
            return cifrador.doFinal(ivYCifrado, BYTES_IV, ivYCifrado.length - BYTES_IV);
        } catch (GeneralSecurityException e) {
            throw new ExcepcionSeguridad("Mensaje ilegible", "la etiqueta AES/GCM no coincide");
        }
    }

    public static String b64(byte[] datos) {
        return Base64.getEncoder().encodeToString(datos);
    }

    public static byte[] desdeB64(String texto) {
        try {
            return Base64.getDecoder().decode(texto);
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new ExcepcionValidacion("Dato Base64 inválido");
        }
    }

    public static String b64Url(byte[] datos) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(datos);
    }

    public static byte[] utf8(String texto) {
        return texto.getBytes(StandardCharsets.UTF_8);
    }
}
