package securevault.nucleo.seguridad;

import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import securevault.comun.ValidacionExcepcion;
import securevault.nucleo.dominio.PropositoCodigo;

/**
 * Emite y valida códigos de un solo uso de seis dígitos. Solo se guarda el hash PBKDF2 del código,
 * en memoria del servidor; cada código vence, admite pocos intentos y se descarta al usarse.
 */
public final class CodigoVerificacionServicio {

    public static final long MINUTOS_VIGENCIA = 5;

    private static final int LONGITUD_CODIGO = 6;
    private static final int BASE_DECIMAL = 10;
    private static final char PRIMER_DIGITO = '0';
    private static final long VIGENCIA_MILISEGUNDOS = TimeUnit.MINUTES.toMillis(MINUTOS_VIGENCIA);
    private static final long SEGUNDOS_ESPERA_REENVIO = 30;
    private static final long ESPERA_REENVIO_MILISEGUNDOS = TimeUnit.SECONDS.toMillis(SEGUNDOS_ESPERA_REENVIO);
    private static final int INTENTOS_PERMITIDOS = 3;
    private static final int SIN_INTENTOS = 0;
    private static final int PRIMER_INDICE = 0;
    private static final String SEPARADOR_LLAVE = ":";
    private static final String ESPERA_REENVIO = "Espera unos segundos antes de pedir otro código.";

    private final SecureRandom aleatorio = new SecureRandom();
    private final Map<String, CodigoPendiente> codigosPendientes = new HashMap<>();

    /** Devuelve el código en claro para enviarlo; quien llama debe borrarlo con ceros. */
    public synchronized char[] emitir(long idUsuario, PropositoCodigo proposito) {
        long ahora = System.currentTimeMillis();
        String llave = crearLlave(idUsuario, proposito);
        CodigoPendiente anterior = codigosPendientes.get(llave);
        if (anterior != null && ahora - anterior.emitidoEn < ESPERA_REENVIO_MILISEGUNDOS) {
            throw new ValidacionExcepcion(ESPERA_REENVIO);
        }
        char[] codigo = generar();
        codigosPendientes.put(llave, new CodigoPendiente(HashSecreto.hash(codigo), ahora));
        return codigo;
    }

    public synchronized boolean verificar(long idUsuario, PropositoCodigo proposito, char[] codigo) {
        String llave = crearLlave(idUsuario, proposito);
        CodigoPendiente pendiente = codigosPendientes.get(llave);
        boolean esCorrecto = false;
        if (pendiente != null) {
            boolean estaVigente = System.currentTimeMillis() - pendiente.emitidoEn <= VIGENCIA_MILISEGUNDOS;
            esCorrecto = estaVigente && HashSecreto.verificar(codigo, pendiente.hash);
            pendiente.intentosRestantes--;
            if (esCorrecto || !estaVigente || pendiente.intentosRestantes <= SIN_INTENTOS) {
                codigosPendientes.remove(llave);
            }
        }
        return esCorrecto;
    }

    public synchronized void descartar(long idUsuario, PropositoCodigo proposito) {
        codigosPendientes.remove(crearLlave(idUsuario, proposito));
    }

    private char[] generar() {
        char[] codigo = new char[LONGITUD_CODIGO];
        for (int indice = PRIMER_INDICE; indice < LONGITUD_CODIGO; indice++) {
            codigo[indice] = (char) (PRIMER_DIGITO + aleatorio.nextInt(BASE_DECIMAL));
        }
        return codigo;
    }

    private static String crearLlave(long idUsuario, PropositoCodigo proposito) {
        return idUsuario + SEPARADOR_LLAVE + proposito.name();
    }

    private static final class CodigoPendiente {

        private final String hash;
        private final long emitidoEn;
        private int intentosRestantes = INTENTOS_PERMITIDOS;

        private CodigoPendiente(String hash, long emitidoEn) {
            this.hash = hash;
            this.emitidoEn = emitidoEn;
        }
    }
}
