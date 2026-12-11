package securevault.comun;

public final class ExcepcionSeguridad extends RuntimeException {

    private static final long serialVersionUID = 1L;
    private static final String CONEXION_RECHAZADA = "Conexión rechazada";

    private final String detalleInterno;

    public ExcepcionSeguridad(String mensajePublico, String detalleInterno) {
        super(mensajePublico);
        this.detalleInterno = detalleInterno;
    }

    public static ExcepcionSeguridad conexionRechazada(String detalleInterno) {
        return new ExcepcionSeguridad(CONEXION_RECHAZADA, detalleInterno);
    }

    public String getDetalleInterno() {
        return detalleInterno;
    }
}
