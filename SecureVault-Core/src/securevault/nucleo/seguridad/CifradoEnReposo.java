package securevault.nucleo.seguridad;

import java.nio.charset.StandardCharsets;

import securevault.comun.CriptoComun;
import securevault.comun.ViolacionSeguridadExcepcion;

public final class CifradoEnReposo {

    private static final int BYTES_LLAVE = 32;
    private static final String PREFIJO_DATOS_ASOCIADOS = "securevault.ordenes.";
    private static final String TAMANO_LLAVE_INVALIDO = "La llave de cifrado en reposo debe medir 32 bytes";
    private static final String ORDEN_ALTERADA = "La orden almacenada fue alterada";
    private static final String COLUMNA_NO_DESCIFRADA = "no se pudo descifrar la columna %s (dato modificado en la BD)";

    private final byte[] llave;

    public CifradoEnReposo(byte[] llave) {
        if (llave.length != BYTES_LLAVE) {
            throw new IllegalArgumentException(TAMANO_LLAVE_INVALIDO);
        }
        this.llave = llave.clone();
    }

    public String cifrar(String columna, byte[] textoPlano) {
        return CriptoComun.aBase64(CriptoComun.cifrarAesGcm(llave, textoPlano, construirDatosAsociados(columna)));
    }

    public String cifrarTexto(String columna, String textoPlano) {
        return cifrar(columna, textoPlano.getBytes(StandardCharsets.UTF_8));
    }

    public byte[] descifrar(String columna, String valorAlmacenado) {
        try {
            return CriptoComun.descifrarAesGcm(llave, CriptoComun.desdeBase64(valorAlmacenado),
                    construirDatosAsociados(columna));
        } catch (ViolacionSeguridadExcepcion e) {
            throw new ViolacionSeguridadExcepcion(ORDEN_ALTERADA, String.format(COLUMNA_NO_DESCIFRADA, columna));
        }
    }

    public String descifrarTexto(String columna, String valorAlmacenado) {
        return new String(descifrar(columna, valorAlmacenado), StandardCharsets.UTF_8);
    }

    private static byte[] construirDatosAsociados(String columna) {
        return CriptoComun.aUtf8(PREFIJO_DATOS_ASOCIADOS + columna);
    }
}
