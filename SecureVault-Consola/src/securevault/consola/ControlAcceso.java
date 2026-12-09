package securevault.consola;

import securevault.comun.ExcepcionSeguridad;

/**
 * Controles de disponibilidad por IP (docs/protocolo-cliente-proxy.md, secciones 6 y 7): rate limiting de
 * conexiones y tramas, y máximo de conexiones simultáneas.
 */
final class ControlAcceso {

    static final String SIN_MOTIVO = "";

    private static final int FACTOR_DE_RAFAGA = 2;
    private static final String LIMITE_DE_PETICIONES = "rate limiting: demasiadas peticiones por segundo";
    private static final String LIMITE_DE_CONEXIONES = "demasiadas conexiones simultáneas desde la misma IP";

    private final LimitadorPeticiones limitador;
    private final ControlConexiones conexiones;

    ControlAcceso(int peticionesPorSegundo, int conexionesPorIp) {
        this.limitador = new LimitadorPeticiones(peticionesPorSegundo, peticionesPorSegundo * FACTOR_DE_RAFAGA);
        this.conexiones = new ControlConexiones(conexionesPorIp);
    }

    /** Al aceptar un socket: devuelve SIN_MOTIVO si se admite (y lo cuenta), o el motivo del rechazo. */
    String admitirConexion(String ip, long ahora) {
        String motivo = SIN_MOTIVO;
        if (!limitador.permitir(ip, ahora)) {
            motivo = LIMITE_DE_PETICIONES;
        } else if (!conexiones.registrar(ip)) {
            motivo = LIMITE_DE_CONEXIONES;
        }
        return motivo;
    }

    /** Antes de procesar cada trama: lanza ExcepcionSeguridad si la IP superó su tasa. */
    void verificarPeticion(String ip, long ahora) {
        if (!limitador.permitir(ip, ahora)) {
            throw ExcepcionSeguridad.conexionRechazada(LIMITE_DE_PETICIONES);
        }
    }

    void liberarConexion(String ip) {
        conexiones.liberar(ip);
    }
}
