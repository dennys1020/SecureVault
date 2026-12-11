package securevault.comun;

import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

final class FormatoTramaComun {

    static final int INDICE_VERSION = 0;

    private static final String SEPARADOR = "|";
    private static final String PATRON_SEPARADOR = Pattern.quote(SEPARADOR);
    private static final int SIN_LIMITE_CAMPOS = -1;
    private static final String FORMATO_INVALIDO = "trama con formato inválido";

    private FormatoTramaComun() {
    }

    static String unir(String... campos) {
        return String.join(SEPARADOR, campos);
    }

    static byte[] unirComoBytes(String... campos) {
        return unir(campos).getBytes(StandardCharsets.US_ASCII);
    }

    static String[] dividir(byte[] trama, int cantidadCamposEsperada, String versionEsperada) {
        String[] campos = new String(trama, StandardCharsets.US_ASCII).split(PATRON_SEPARADOR, SIN_LIMITE_CAMPOS);
        if (campos.length != cantidadCamposEsperada || !versionEsperada.equals(campos[INDICE_VERSION])) {
            throw ViolacionSeguridadExcepcion.conexionRechazada(FORMATO_INVALIDO);
        }
        return campos;
    }
}
