package securevault.comun;

import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

final class FormatoTrama {

    static final int INDICE_VERSION = 0;

    private static final String SEPARADOR = "|";
    private static final String SEPARADOR_REGEX = Pattern.quote(SEPARADOR);
    private static final int SIN_LIMITE_DE_CAMPOS = -1;
    private static final String FORMATO_INVALIDO = "trama con formato inválido";

    private FormatoTrama() {
    }

    static String unir(String... campos) {
        return String.join(SEPARADOR, campos);
    }

    static byte[] unirEnBytes(String... campos) {
        return unir(campos).getBytes(StandardCharsets.US_ASCII);
    }

    static String[] separar(byte[] trama, int camposEsperados, String versionEsperada) {
        String[] partes = new String(trama, StandardCharsets.US_ASCII).split(SEPARADOR_REGEX, SIN_LIMITE_DE_CAMPOS);
        if (partes.length != camposEsperados || !versionEsperada.equals(partes[INDICE_VERSION])) {
            throw ExcepcionSeguridad.conexionRechazada(FORMATO_INVALIDO);
        }
        return partes;
    }
}
