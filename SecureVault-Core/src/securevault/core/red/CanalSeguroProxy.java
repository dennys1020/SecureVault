package securevault.core.red;

import securevault.core.seguridad.Cripto;
import securevault.core.seguridad.ExcepcionSeguridad;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.regex.Pattern;

/**
 * Trama entre Proxy y Servidor Central (una línea terminada en '\n'):
 *
 *   SV1|accessKeyId|marcaTiempoMs|nonceB64|cuerpoB64|hmacB64
 *
 *   cuerpo = AES-256/GCM(llaveCifrado, Mensaje, AAD = "SV1|accessKeyId|marcaTiempoMs|nonceB64")  (IV de 12 bytes al inicio)
 *   hmac   = HmacSHA256(llaveMac, "SV1|accessKeyId|marcaTiempoMs|nonceB64|cuerpoB64")
 *   llaveMac     = HmacSHA256(PSK, "SecureVault/v1/mac")
 *   llaveCifrado = HmacSHA256(PSK, "SecureVault/v1/enc")
 *
 * El mismo formato se usa en las respuestas. El proxy puede usar esta misma clase (sellar sus peticiones y abrir las respuestas).
 */
public final class CanalSeguroProxy {

    public static final String VERSION = "SV1";
    public static final int TAMANO_MAXIMO_TRAMA = 2 * 1024 * 1024;
    private static final long VENTANA_MS = 30 * 1000L;
    private static final int BYTES_NONCE = 16;
    private static final Pattern NONCE = Pattern.compile("^[A-Za-z0-9+/]{22}==$");

    private final String accessKeyId;
    private final byte[] llaveMac;
    private final byte[] llaveCifrado;
    private final RegistroNonces nonces = new RegistroNonces(2 * VENTANA_MS);

    public CanalSeguroProxy(String accessKeyId, byte[] psk) {
        this.accessKeyId = accessKeyId;
        this.llaveMac = Cripto.derivarLlave(psk, "SecureVault/v1/mac");
        this.llaveCifrado = Cripto.derivarLlave(psk, "SecureVault/v1/enc");
    }

    /** Verifica HMAC, Access Key ID, ventana de tiempo y nonce; luego descifra. Cualquier falla lanza ExcepcionSeguridad. */
    public Mensaje abrir(byte[] trama, long ahora) {
        String[] partes = new String(trama, StandardCharsets.US_ASCII).split("\\|", -1);
        if (partes.length != 6 || !VERSION.equals(partes[0])) {
            throw rechazo("trama con formato inválido");
        }
        String encabezado = partes[0] + "|" + partes[1] + "|" + partes[2] + "|" + partes[3];
        String hmacEsperado = Cripto.b64(Cripto.hmacSha256(llaveMac, Cripto.utf8(encabezado + "|" + partes[4])));
        if (!Cripto.iguales(Cripto.utf8(hmacEsperado), Cripto.utf8(partes[5]))) {
            throw rechazo("HMAC-SHA256 del proxy inválido");
        }
        if (!Cripto.iguales(Cripto.utf8(accessKeyId), Cripto.utf8(partes[1]))) {
            throw rechazo("Access Key ID desconocido");
        }
        long marca;
        try {
            marca = Long.parseLong(partes[2]);
        } catch (NumberFormatException e) {
            throw rechazo("marca de tiempo inválida");
        }
        if (Math.abs(ahora - marca) > VENTANA_MS) {
            throw rechazo("marca de tiempo fuera de la ventana de 30 s");
        }
        if (!NONCE.matcher(partes[3]).matches() || !nonces.registrarSiEsNuevo(partes[3], ahora)) {
            throw rechazo("nonce inválido o repetido (replay)");
        }
        byte[] claro = Cripto.descifrarAesGcm(llaveCifrado, Cripto.desdeB64(partes[4]), Cripto.utf8(encabezado));
        try {
            return Mensaje.decodificar(claro);
        } finally {
            Arrays.fill(claro, (byte) 0);
        }
    }

    /** Arma la trama cifrada y firmada (sin el '\n' final). */
    public byte[] sellar(Mensaje mensaje, long ahora) {
        String encabezado = VERSION + "|" + accessKeyId + "|" + ahora + "|" + Cripto.b64(Cripto.aleatorio(BYTES_NONCE));
        byte[] claro = mensaje.codificar();
        String cuerpo = Cripto.b64(Cripto.cifrarAesGcm(llaveCifrado, claro, Cripto.utf8(encabezado)));
        Arrays.fill(claro, (byte) 0);
        String hmac = Cripto.b64(Cripto.hmacSha256(llaveMac, Cripto.utf8(encabezado + "|" + cuerpo)));
        return (encabezado + "|" + cuerpo + "|" + hmac).getBytes(StandardCharsets.US_ASCII);
    }

    /** Lee una línea con tope de tamaño. Devuelve null si el otro extremo cerró la conexión. */
    public static byte[] leerTrama(InputStream entrada) throws IOException {
        ByteArrayOutputStream linea = new ByteArrayOutputStream();
        int leido;
        while ((leido = entrada.read()) != -1) {
            if (leido == '\n') {
                return linea.toByteArray();
            }
            if (leido != '\r') {
                if (linea.size() >= TAMANO_MAXIMO_TRAMA) {
                    throw rechazo("trama mayor al tamaño máximo permitido");
                }
                linea.write(leido);
            }
        }
        return linea.size() == 0 ? null : linea.toByteArray();
    }

    private static ExcepcionSeguridad rechazo(String detalle) {
        return new ExcepcionSeguridad("Conexión rechazada", detalle);
    }
}
