package securevault.comun;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;

public final class CanalSeguroProxy {

    public static final String VERSION = "SV1";
    public static final int TAMANO_MAXIMO_TRAMA = 2 * 1024 * 1024;

    private static final int CANTIDAD_CAMPOS = 6;
    private static final int INDICE_ID_LLAVE_ACCESO = 1;
    private static final int INDICE_MARCA_TIEMPO = 2;
    private static final int INDICE_NONCE = 3;
    private static final int INDICE_CUERPO = 4;
    private static final int INDICE_HMAC = 5;
    private static final int BYTES_MINIMOS_PSK = 32;
    private static final byte BYTE_CERO = 0;
    private static final String VARIABLE_ID_LLAVE_ACCESO = "SV_ACCESS_KEY_ID";
    private static final String VARIABLE_PSK = "SV_PSK";
    private static final String FORMATO_ID_LLAVE_ACCESO = "[A-Za-z0-9-]{8,64}";
    private static final String PROPOSITO_MAC = "SecureVault/v1/mac";
    private static final String PROPOSITO_CIFRADO = "SecureVault/v1/enc";
    private static final String HMAC_INVALIDO = "HMAC-SHA256 del proxy inválido";
    private static final String ID_LLAVE_ACCESO_DESCONOCIDO = "Access Key ID desconocido";
    private static final String ID_LLAVE_ACCESO_INVALIDO = "SV_ACCESS_KEY_ID debe tener de 8 a 64 caracteres ASCII: "
            + "letras, números o guiones";

    private final String idLlaveAcceso;
    private final byte[] llaveMac;
    private final byte[] llaveCifrado;
    private final RepeticionValidador repeticionValidador = new RepeticionValidador();

    public CanalSeguroProxy(String idLlaveAcceso, byte[] llavePrecompartida) {
        this.idLlaveAcceso = idLlaveAcceso;
        this.llaveMac = CriptoComun.derivarLlave(llavePrecompartida, PROPOSITO_MAC);
        this.llaveCifrado = CriptoComun.derivarLlave(llavePrecompartida, PROPOSITO_CIFRADO);
    }

    public static CanalSeguroProxy desdeEntorno() {
        String identificador = VariablesEntornoComun.getRequerida(VARIABLE_ID_LLAVE_ACCESO);
        if (!identificador.matches(FORMATO_ID_LLAVE_ACCESO)) {
            throw new IllegalStateException(ID_LLAVE_ACCESO_INVALIDO);
        }
        byte[] llavePrecompartida = VariablesEntornoComun.getLlaveConLongitudMinima(VARIABLE_PSK, BYTES_MINIMOS_PSK);
        try {
            return new CanalSeguroProxy(identificador, llavePrecompartida);
        } finally {
            Arrays.fill(llavePrecompartida, BYTE_CERO);
        }
    }

    public static byte[] leerTrama(InputStream entrada) throws IOException {
        byte[] trama;
        try {
            trama = TransporteTramasComun.leer(entrada, TAMANO_MAXIMO_TRAMA);
        } catch (EOFException e) {
            trama = null;
        }
        return trama;
    }

    public Mensaje abrir(byte[] trama, long ahora) {
        String[] campos = FormatoTramaComun.dividir(trama, CANTIDAD_CAMPOS, VERSION);
        String encabezado = FormatoTramaComun.unir(campos[FormatoTramaComun.INDICE_VERSION],
                campos[INDICE_ID_LLAVE_ACCESO], campos[INDICE_MARCA_TIEMPO], campos[INDICE_NONCE]);
        String hmacEsperado = calcularHmac(encabezado, campos[INDICE_CUERPO]);
        if (!CriptoComun.sonIguales(CriptoComun.aUtf8(hmacEsperado), CriptoComun.aUtf8(campos[INDICE_HMAC]))) {
            throw ViolacionSeguridadExcepcion.conexionRechazada(HMAC_INVALIDO);
        }
        byte[] idLlaveAccesoRecibido = CriptoComun.aUtf8(campos[INDICE_ID_LLAVE_ACCESO]);
        if (!CriptoComun.sonIguales(CriptoComun.aUtf8(idLlaveAcceso), idLlaveAccesoRecibido)) {
            throw ViolacionSeguridadExcepcion.conexionRechazada(ID_LLAVE_ACCESO_DESCONOCIDO);
        }
        repeticionValidador.validar(campos[INDICE_MARCA_TIEMPO], campos[INDICE_NONCE], ahora);
        return CuerpoCifradoComun.descifrar(llaveCifrado, campos[INDICE_CUERPO], encabezado);
    }

    public byte[] sellar(Mensaje mensaje, long ahora) {
        String encabezado = FormatoTramaComun.unir(VERSION, idLlaveAcceso, Long.toString(ahora),
                RepeticionValidador.generarNonce());
        String cuerpo = CuerpoCifradoComun.cifrar(llaveCifrado, mensaje, encabezado);
        String hmac = calcularHmac(encabezado, cuerpo);
        return FormatoTramaComun.unirComoBytes(encabezado, cuerpo, hmac);
    }

    private String calcularHmac(String encabezado, String cuerpo) {
        byte[] datosAutenticados = CriptoComun.aUtf8(FormatoTramaComun.unir(encabezado, cuerpo));
        return CriptoComun.aBase64(CriptoComun.hmacSha256(llaveMac, datosAutenticados));
    }
}
