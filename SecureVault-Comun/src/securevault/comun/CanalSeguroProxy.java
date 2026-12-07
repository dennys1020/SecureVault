package securevault.comun;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;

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
 * El mismo formato se usa en las respuestas. El proxy usa esta misma clase (sella sus peticiones y abre
 * las respuestas).
 */
public final class CanalSeguroProxy {

    public static final String VERSION = "SV1";
    public static final int TAMANO_MAXIMO_TRAMA = 2 * 1024 * 1024;

    private static final int CAMPOS = 6;
    private static final int INDICE_ACCESS_KEY_ID = 1;
    private static final int INDICE_MARCA_TIEMPO = 2;
    private static final int INDICE_NONCE = 3;
    private static final int INDICE_CUERPO = 4;
    private static final int INDICE_HMAC = 5;
    private static final String PROPOSITO_MAC = "SecureVault/v1/mac";
    private static final String PROPOSITO_CIFRADO = "SecureVault/v1/enc";
    private static final String HMAC_INVALIDO = "HMAC-SHA256 del proxy inválido";
    private static final String ACCESS_KEY_ID_DESCONOCIDO = "Access Key ID desconocido";

    private final String accessKeyId;
    private final byte[] llaveMac;
    private final byte[] llaveCifrado;
    private final ControlRepeticion controlRepeticion = new ControlRepeticion();

    public CanalSeguroProxy(String accessKeyId, byte[] psk) {
        this.accessKeyId = accessKeyId;
        this.llaveMac = Cripto.derivarLlave(psk, PROPOSITO_MAC);
        this.llaveCifrado = Cripto.derivarLlave(psk, PROPOSITO_CIFRADO);
    }

    /** Verifica HMAC, Access Key ID, ventana y nonce; luego descifra. Cualquier falla lanza ExcepcionSeguridad. */
    public Mensaje abrir(byte[] trama, long ahora) {
        String[] partes = FormatoTrama.separar(trama, CAMPOS, VERSION);
        String encabezado = FormatoTrama.unir(partes[FormatoTrama.INDICE_VERSION], partes[INDICE_ACCESS_KEY_ID],
                partes[INDICE_MARCA_TIEMPO], partes[INDICE_NONCE]);
        String hmacEsperado = calcularHmac(encabezado, partes[INDICE_CUERPO]);
        if (!Cripto.iguales(Cripto.utf8(hmacEsperado), Cripto.utf8(partes[INDICE_HMAC]))) {
            throw ExcepcionSeguridad.conexionRechazada(HMAC_INVALIDO);
        }
        if (!Cripto.iguales(Cripto.utf8(accessKeyId), Cripto.utf8(partes[INDICE_ACCESS_KEY_ID]))) {
            throw ExcepcionSeguridad.conexionRechazada(ACCESS_KEY_ID_DESCONOCIDO);
        }
        controlRepeticion.verificar(partes[INDICE_MARCA_TIEMPO], partes[INDICE_NONCE], ahora);
        return CuerpoCifrado.descifrar(llaveCifrado, partes[INDICE_CUERPO], encabezado);
    }

    /** Arma la trama cifrada y firmada (sin el '\n' final). */
    public byte[] sellar(Mensaje mensaje, long ahora) {
        String encabezado = FormatoTrama.unir(VERSION, accessKeyId, Long.toString(ahora),
                ControlRepeticion.nuevoNonce());
        String cuerpo = CuerpoCifrado.cifrar(llaveCifrado, mensaje, encabezado);
        String hmac = calcularHmac(encabezado, cuerpo);
        return FormatoTrama.unirEnBytes(encabezado, cuerpo, hmac);
    }

    /** Lee una línea con tope de tamaño. Devuelve null si el otro extremo cerró la conexión. */
    public static byte[] leerTrama(InputStream entrada) throws IOException {
        byte[] trama;
        try {
            trama = TransporteTramas.leer(entrada, TAMANO_MAXIMO_TRAMA);
        } catch (EOFException e) {
            trama = null;
        }
        return trama;
    }

    private String calcularHmac(String encabezado, String cuerpo) {
        return Cripto.b64(Cripto.hmacSha256(llaveMac, Cripto.utf8(FormatoTrama.unir(encabezado, cuerpo))));
    }
}
