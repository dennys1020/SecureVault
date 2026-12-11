package securevault.consola;

import java.util.logging.Level;
import java.util.logging.Logger;

final class InterruptorCircuito {

    private static final Logger REGISTRADOR = Logger.getLogger(InterruptorCircuito.class.getName());
    private static final int FALLOS_PARA_ABRIR = 5;
    private static final long MILISEGUNDOS_ABIERTO = 30 * 1000L;
    private static final int SIN_FALLOS = 0;
    private static final String CIRCUITO_ABIERTO =
            "circuit breaker ABIERTO: el servidor falló {0} veces seguidas; se rechaza sin reenviar durante 30 s";
    private static final String CIRCUITO_CERRADO = "circuit breaker CERRADO: el servidor volvió a responder";

    private int fallosConsecutivos = SIN_FALLOS;
    private long abiertoHasta;
    private boolean esPruebaEnCurso;

    synchronized boolean permitePeticion(long ahora) {
        boolean estaCerrado = fallosConsecutivos < FALLOS_PARA_ABRIR;
        boolean esMomentoPrueba = !estaCerrado && ahora >= abiertoHasta && !esPruebaEnCurso;
        if (esMomentoPrueba) {
            esPruebaEnCurso = true;
        }
        return estaCerrado || esMomentoPrueba;
    }

    synchronized void anotarExito() {
        if (fallosConsecutivos >= FALLOS_PARA_ABRIR) {
            REGISTRADOR.log(Level.WARNING, CIRCUITO_CERRADO);
        }
        fallosConsecutivos = SIN_FALLOS;
        esPruebaEnCurso = false;
    }

    synchronized void anotarFallo(long ahora) {
        fallosConsecutivos++;
        esPruebaEnCurso = false;
        if (fallosConsecutivos >= FALLOS_PARA_ABRIR) {
            abiertoHasta = ahora + MILISEGUNDOS_ABIERTO;
            REGISTRADOR.log(Level.WARNING, CIRCUITO_ABIERTO, fallosConsecutivos);
        }
    }
}
