package securevault.comun;

/**
 * Un control de seguridad rechazó la petición.
 * getMessage() es el texto genérico que ve el cliente; el detalle interno solo va a la bitácora.
 */
public final class ExcepcionSeguridad extends RuntimeException {

    private static final long serialVersionUID = 1L;
    private static final String CONEXION_RECHAZADA = "Conexión rechazada";

    private final String detalleInterno;

    public ExcepcionSeguridad(String mensajePublico, String detalleInterno) {
        super(mensajePublico);
        this.detalleInterno = detalleInterno;
    }

    /** Rechazo de una trama o conexión: el cliente solo ve "Conexión rechazada". */
    public static ExcepcionSeguridad conexionRechazada(String detalleInterno) {
        return new ExcepcionSeguridad(CONEXION_RECHAZADA, detalleInterno);
    }

    public String getDetalleInterno() {
        return detalleInterno;
    }
}
