package securevault.comun;

import java.util.regex.Pattern;

/**
 * Control anti-replay compartido por los dos tramos (cliente ↔ proxy y proxy ↔ servidor):
 * la marca de tiempo debe estar dentro de la ventana y el nonce no puede repetirse dentro de ella.
 */
final class ControlRepeticion {

    static final long VENTANA_MS = 30 * 1000L;
    static final int BYTES_NONCE = 16;

    private static final int VENTANAS_DE_RETENCION = 2;
    private static final Pattern FORMATO_NONCE = Pattern.compile("^[A-Za-z0-9+/]{22}==$");
    private static final String MARCA_INVALIDA = "marca de tiempo inválida";
    private static final String MARCA_FUERA_DE_VENTANA = "marca de tiempo fuera de la ventana de 30 s";
    private static final String NONCE_INVALIDO_O_REPETIDO = "nonce inválido o repetido (replay)";

    private final RegistroNonces noncesVistos = new RegistroNonces(VENTANAS_DE_RETENCION * VENTANA_MS);

    static String nuevoNonce() {
        return Cripto.b64(Cripto.aleatorio(BYTES_NONCE));
    }

    /** Lanza ExcepcionSeguridad si la marca de tiempo está fuera de la ventana o el nonce es inválido o repetido. */
    void verificar(String marcaTiempoTexto, String nonce, long ahora) {
        long marcaTiempo = leerMarcaTiempo(marcaTiempoTexto);
        if (Math.abs(ahora - marcaTiempo) > VENTANA_MS) {
            throw ExcepcionSeguridad.conexionRechazada(MARCA_FUERA_DE_VENTANA);
        }
        if (!FORMATO_NONCE.matcher(nonce).matches() || !noncesVistos.registrarSiEsNuevo(nonce, ahora)) {
            throw ExcepcionSeguridad.conexionRechazada(NONCE_INVALIDO_O_REPETIDO);
        }
    }

    private static long leerMarcaTiempo(String marcaTiempoTexto) {
        try {
            return Long.parseLong(marcaTiempoTexto);
        } catch (NumberFormatException e) {
            throw ExcepcionSeguridad.conexionRechazada(MARCA_INVALIDA);
        }
    }
}
