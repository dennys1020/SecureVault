package securevault.nucleo.dominio;

import java.util.Base64;

import securevault.comun.ValidacionExcepcion;

public final class FirmaDigital {

    private static final int BYTES_MINIMOS = 256;
    private static final int BYTES_MAXIMOS = 512;
    private static final String VACIO = "";
    private static final String CODIFICACION_INVALIDA = "Firma digital mal codificada";
    private static final String TAMANO_INVALIDO = "Firma digital de tamaño inválido";

    private final byte[] bytesFirma;

    public FirmaDigital(String base64) {
        byte[] bytesDecodificados;
        try {
            bytesDecodificados = Base64.getDecoder().decode(base64 == null ? VACIO : base64);
        } catch (IllegalArgumentException e) {
            throw new ValidacionExcepcion(CODIFICACION_INVALIDA);
        }
        if (bytesDecodificados.length < BYTES_MINIMOS || bytesDecodificados.length > BYTES_MAXIMOS) {
            throw new ValidacionExcepcion(TAMANO_INVALIDO);
        }
        this.bytesFirma = bytesDecodificados;
    }

    public byte[] getBytes() {
        return bytesFirma.clone();
    }

    public String aBase64() {
        return Base64.getEncoder().encodeToString(bytesFirma);
    }
}
