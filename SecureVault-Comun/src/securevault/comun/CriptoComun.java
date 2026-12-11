package securevault.comun;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class CriptoComun {

    private static final SecureRandom GENERADOR_ALEATORIO = new SecureRandom();
    private static final String ALGORITMO_HMAC = "HmacSHA256";
    private static final String ALGORITMO_HASH = "SHA-256";
    private static final String ALGORITMO_AES = "AES";
    private static final String TRANSFORMACION_AES_GCM = "AES/GCM/NoPadding";
    private static final int BYTES_IV = 12;
    private static final int BITS_POR_BYTE = 8;
    private static final int BITS_ETIQUETA = 128;
    private static final int BYTES_ETIQUETA = BITS_ETIQUETA / BITS_POR_BYTE;
    private static final int INDICE_INICIO = 0;
    private static final char[] DIGITOS_HEXADECIMALES = "0123456789abcdef".toCharArray();
    private static final int DIGITOS_HEX_POR_BYTE = 2;
    private static final int BITS_POR_DIGITO_HEX = 4;
    private static final int MASCARA_DIGITO_HEX = 0x0F;
    private static final int SIGUIENTE_DIGITO = 1;
    private static final String HMAC_NO_DISPONIBLE = "HmacSHA256 no disponible";
    private static final String HASH_NO_DISPONIBLE = "SHA-256 no disponible";
    private static final String CIFRADO_FALLIDO = "No se pudo cifrar";
    private static final String MENSAJE_ILEGIBLE = "Mensaje ilegible";
    private static final String CIFRADO_DEMASIADO_CORTO = "texto cifrado demasiado corto";
    private static final String ETIQUETA_NO_COINCIDE = "la etiqueta AES/GCM no coincide";
    private static final String BASE64_INVALIDO = "Dato Base64 inválido";

    private CriptoComun() {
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

    public static byte[] derivarLlave(byte[] secreto, String proposito) {
        return hmacSha256(secreto, aUtf8(proposito));
    }

    public static byte[] sha256(byte[] datos) {
        try {
            return MessageDigest.getInstance(ALGORITMO_HASH).digest(datos);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(HASH_NO_DISPONIBLE, e);
        }
    }

    public static String sha256Hex(byte[] datos) {
        return aHex(sha256(datos));
    }

    public static String sha256Hex(String texto) {
        return sha256Hex(aUtf8(texto));
    }

    public static String aHex(byte[] datos) {
        char[] caracteresHex = new char[datos.length * DIGITOS_HEX_POR_BYTE];
        for (int i = 0; i < datos.length; i++) {
            int posicion = i * DIGITOS_HEX_POR_BYTE;
            caracteresHex[posicion] = DIGITOS_HEXADECIMALES[(datos[i] >> BITS_POR_DIGITO_HEX) & MASCARA_DIGITO_HEX];
            caracteresHex[posicion + SIGUIENTE_DIGITO] = DIGITOS_HEXADECIMALES[datos[i] & MASCARA_DIGITO_HEX];
        }
        return new String(caracteresHex);
    }

    public static boolean sonIguales(byte[] primero, byte[] segundo) {
        boolean estanAmbosPresentes = primero != null && segundo != null;
        return estanAmbosPresentes && MessageDigest.isEqual(primero, segundo);
    }

    public static byte[] generarBytesAleatorios(int cantidadBytes) {
        byte[] bytesAleatorios = new byte[cantidadBytes];
        GENERADOR_ALEATORIO.nextBytes(bytesAleatorios);
        return bytesAleatorios;
    }

    public static byte[] cifrarAesGcm(byte[] llave, byte[] textoPlano, byte[] datosAsociados) {
        byte[] vectorInicializacion = generarBytesAleatorios(BYTES_IV);
        try {
            GCMParameterSpec parametros = new GCMParameterSpec(BITS_ETIQUETA, vectorInicializacion);
            Cipher cifrador = crearCifradorGcm(Cipher.ENCRYPT_MODE, llave, parametros);
            cifrador.updateAAD(datosAsociados);
            return concatenar(vectorInicializacion, cifrador.doFinal(textoPlano));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(CIFRADO_FALLIDO, e);
        }
    }

    public static byte[] descifrarAesGcm(byte[] llave, byte[] ivYCifrado, byte[] datosAsociados) {
        if (ivYCifrado == null || ivYCifrado.length < BYTES_IV + BYTES_ETIQUETA) {
            throw new ViolacionSeguridadExcepcion(MENSAJE_ILEGIBLE, CIFRADO_DEMASIADO_CORTO);
        }
        try {
            GCMParameterSpec parametros = new GCMParameterSpec(BITS_ETIQUETA, ivYCifrado, INDICE_INICIO, BYTES_IV);
            Cipher cifrador = crearCifradorGcm(Cipher.DECRYPT_MODE, llave, parametros);
            cifrador.updateAAD(datosAsociados);
            return cifrador.doFinal(ivYCifrado, BYTES_IV, ivYCifrado.length - BYTES_IV);
        } catch (GeneralSecurityException e) {
            throw new ViolacionSeguridadExcepcion(MENSAJE_ILEGIBLE, ETIQUETA_NO_COINCIDE);
        }
    }

    public static String aBase64(byte[] datos) {
        return Base64.getEncoder().encodeToString(datos);
    }

    public static byte[] desdeBase64(String texto) {
        try {
            return Base64.getDecoder().decode(texto);
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new ValidacionExcepcion(BASE64_INVALIDO);
        }
    }

    public static String aBase64Url(byte[] datos) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(datos);
    }

    public static byte[] aUtf8(String texto) {
        return texto.getBytes(StandardCharsets.UTF_8);
    }

    private static Cipher crearCifradorGcm(int modoCifrado, byte[] llave, GCMParameterSpec parametros)
            throws GeneralSecurityException {
        Cipher cifrador = Cipher.getInstance(TRANSFORMACION_AES_GCM);
        cifrador.init(modoCifrado, new SecretKeySpec(llave, ALGORITMO_AES), parametros);
        return cifrador;
    }

    private static byte[] concatenar(byte[] primero, byte[] segundo) {
        byte[] resultado = new byte[primero.length + segundo.length];
        System.arraycopy(primero, INDICE_INICIO, resultado, INDICE_INICIO, primero.length);
        System.arraycopy(segundo, INDICE_INICIO, resultado, primero.length, segundo.length);
        return resultado;
    }
}
