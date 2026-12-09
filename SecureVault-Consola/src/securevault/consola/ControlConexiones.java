package securevault.consola;

import java.util.HashMap;
import java.util.Map;

/** Máximo de conexiones simultáneas por IP, para que un solo equipo no ocupe todos los hilos del proxy. */
final class ControlConexiones {

    private static final int SIN_CONEXIONES = 0;
    private static final int UNA_CONEXION = 1;

    private final int maximoPorIp;
    private final Map<String, Integer> abiertasPorIp = new HashMap<>();

    ControlConexiones(int maximoPorIp) {
        this.maximoPorIp = maximoPorIp;
    }

    /** Registra la conexión si la IP no llegó al máximo; devuelve false si debe rechazarse. */
    synchronized boolean registrar(String ip) {
        int abiertas = abiertasPorIp.getOrDefault(ip, SIN_CONEXIONES);
        boolean aceptada = abiertas < maximoPorIp;
        if (aceptada) {
            abiertasPorIp.put(ip, abiertas + UNA_CONEXION);
        }
        return aceptada;
    }

    synchronized void liberar(String ip) {
        int restantes = abiertasPorIp.getOrDefault(ip, UNA_CONEXION) - UNA_CONEXION;
        if (restantes > SIN_CONEXIONES) {
            abiertasPorIp.put(ip, restantes);
        } else {
            abiertasPorIp.remove(ip);
        }
    }
}
