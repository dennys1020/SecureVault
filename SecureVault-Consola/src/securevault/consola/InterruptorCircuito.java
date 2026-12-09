package securevault.consola;

/**
 * Circuit breaker hacia el servidor central: tras FALLOS_PARA_ABRIR fallos seguidos se abre y durante
 * TIEMPO_ABIERTO_MS el proxy responde de inmediato "servicio no disponible" sin intentar conectarse. Después deja
 * pasar una sola petición de prueba (semiabierto): si funciona se cierra; si falla vuelve a abrirse.
 */
final class InterruptorCircuito {

    private static final int FALLOS_PARA_ABRIR = 5;
    private static final long TIEMPO_ABIERTO_MS = 30 * 1000L;
    private static final int SIN_FALLOS = 0;
    private static final String CIRCUITO_ABIERTO = "circuit breaker ABIERTO: el servidor falló ";
    private static final String VECES_SEGUIDAS = " veces seguidas; se rechaza sin reenviar durante 30 s";
    private static final String CIRCUITO_CERRADO = "circuit breaker CERRADO: el servidor volvió a responder";

    private int fallosSeguidos = SIN_FALLOS;
    private long abiertoHasta;
    private boolean pruebaEnCurso;

    /** Devuelve true si la petición puede intentar llegar al servidor. */
    synchronized boolean permitePaso(long ahora) {
        boolean cerrado = fallosSeguidos < FALLOS_PARA_ABRIR;
        boolean tocaPrueba = !cerrado && ahora >= abiertoHasta && !pruebaEnCurso;
        if (tocaPrueba) {
            pruebaEnCurso = true;
        }
        return cerrado || tocaPrueba;
    }

    synchronized void registrarExito() {
        if (fallosSeguidos >= FALLOS_PARA_ABRIR) {
            RegistroEventos.aviso(CIRCUITO_CERRADO);
        }
        fallosSeguidos = SIN_FALLOS;
        pruebaEnCurso = false;
    }

    synchronized void registrarFallo(long ahora) {
        fallosSeguidos++;
        pruebaEnCurso = false;
        if (fallosSeguidos >= FALLOS_PARA_ABRIR) {
            abiertoHasta = ahora + TIEMPO_ABIERTO_MS;
            RegistroEventos.aviso(CIRCUITO_ABIERTO + fallosSeguidos + VECES_SEGUIDAS);
        }
    }
}
