package securevault.consola;

import securevault.comun.ViolacionSeguridadExcepcion;

final class AccesoConexionValidador {

    static final String SIN_MOTIVO = "";

    private static final int FACTOR_RAFAGA = 2;
    private static final String LIMITE_PETICIONES_EXCEDIDO = "rate limiting: demasiadas peticiones por segundo";
    private static final String LIMITE_CONEXIONES_EXCEDIDO = "demasiadas conexiones simultáneas desde la misma IP";

    private final LimitadorPeticiones limitadorPeticiones;
    private final ContadorConexiones contadorConexiones;

    AccesoConexionValidador(int peticionesPorSegundo, int conexionesPorIp) {
        this.limitadorPeticiones = new LimitadorPeticiones(peticionesPorSegundo, peticionesPorSegundo * FACTOR_RAFAGA);
        this.contadorConexiones = new ContadorConexiones(conexionesPorIp);
    }

    String admitirConexion(String direccionIp, long ahora) {
        String motivoRechazo = SIN_MOTIVO;
        if (!limitadorPeticiones.intentarAdquirir(direccionIp, ahora)) {
            motivoRechazo = LIMITE_PETICIONES_EXCEDIDO;
        } else if (!contadorConexiones.registrar(direccionIp)) {
            motivoRechazo = LIMITE_CONEXIONES_EXCEDIDO;
        }
        return motivoRechazo;
    }

    void validarPeticion(String direccionIp, long ahora) {
        if (!limitadorPeticiones.intentarAdquirir(direccionIp, ahora)) {
            throw ViolacionSeguridadExcepcion.conexionRechazada(LIMITE_PETICIONES_EXCEDIDO);
        }
    }

    void liberarConexion(String direccionIp) {
        contadorConexiones.liberar(direccionIp);
    }
}
