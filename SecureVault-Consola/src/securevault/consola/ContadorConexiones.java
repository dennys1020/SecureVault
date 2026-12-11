package securevault.consola;

import java.util.HashMap;
import java.util.Map;

final class ContadorConexiones {

    private static final int SIN_CONEXIONES = 0;
    private static final int UNA_CONEXION = 1;

    private final int maximoPorIp;
    private final Map<String, Integer> conexionesAbiertasPorIp = new HashMap<>();

    ContadorConexiones(int maximoPorIp) {
        this.maximoPorIp = maximoPorIp;
    }

    synchronized boolean registrar(String direccionIp) {
        int conexionesAbiertas = conexionesAbiertasPorIp.getOrDefault(direccionIp, SIN_CONEXIONES);
        boolean esAceptada = conexionesAbiertas < maximoPorIp;
        if (esAceptada) {
            conexionesAbiertasPorIp.put(direccionIp, conexionesAbiertas + UNA_CONEXION);
        }
        return esAceptada;
    }

    synchronized void liberar(String direccionIp) {
        int conexionesRestantes = conexionesAbiertasPorIp.getOrDefault(direccionIp, UNA_CONEXION) - UNA_CONEXION;
        if (conexionesRestantes > SIN_CONEXIONES) {
            conexionesAbiertasPorIp.put(direccionIp, conexionesRestantes);
        } else {
            conexionesAbiertasPorIp.remove(direccionIp);
        }
    }
}
