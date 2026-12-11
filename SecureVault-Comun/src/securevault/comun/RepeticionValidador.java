package securevault.comun;

import java.util.regex.Pattern;

final class RepeticionValidador {

    static final long MILISEGUNDOS_VENTANA = 30 * 1000L;
    static final int BYTES_NONCE = 16;

    private static final int VENTANAS_RETENCION = 2;
    private static final Pattern FORMATO_NONCE = Pattern.compile("^[A-Za-z0-9+/]{22}==$");
    private static final String MARCA_TIEMPO_INVALIDA = "marca de tiempo inválida";
    private static final String MARCA_TIEMPO_FUERA_DE_VENTANA = "marca de tiempo fuera de la ventana de 30 s";
    private static final String NONCE_INVALIDO_O_REPETIDO = "nonce inválido o repetido (replay)";

    private final RegistroNonces noncesVistos = new RegistroNonces(VENTANAS_RETENCION * MILISEGUNDOS_VENTANA);

    static String generarNonce() {
        return CriptoComun.aBase64(CriptoComun.generarBytesAleatorios(BYTES_NONCE));
    }

    void validar(String textoMarcaTiempo, String nonce, long ahora) {
        long marcaTiempo = interpretarMarcaTiempo(textoMarcaTiempo);
        if (Math.abs(ahora - marcaTiempo) > MILISEGUNDOS_VENTANA) {
            throw ViolacionSeguridadExcepcion.conexionRechazada(MARCA_TIEMPO_FUERA_DE_VENTANA);
        }
        boolean tieneFormatoValido = FORMATO_NONCE.matcher(nonce).matches();
        if (!tieneFormatoValido || !noncesVistos.registrarSiEsNuevo(nonce, ahora)) {
            throw ViolacionSeguridadExcepcion.conexionRechazada(NONCE_INVALIDO_O_REPETIDO);
        }
    }

    private static long interpretarMarcaTiempo(String textoMarcaTiempo) {
        try {
            return Long.parseLong(textoMarcaTiempo);
        } catch (NumberFormatException e) {
            throw ViolacionSeguridadExcepcion.conexionRechazada(MARCA_TIEMPO_INVALIDA);
        }
    }
}
