package securevault.comun;

public final class ViolacionSeguridadExcepcion extends RuntimeException {

    private static final long serialVersionUID = 1L;
    private static final String CONEXION_RECHAZADA = "Conexión rechazada";

    private final String detalleInterno;

    public ViolacionSeguridadExcepcion(String mensajePublico, String detalleInterno) {
        super(mensajePublico);
        this.detalleInterno = detalleInterno;
    }

    public static ViolacionSeguridadExcepcion conexionRechazada(String detalleInterno) {
        return new ViolacionSeguridadExcepcion(CONEXION_RECHAZADA, detalleInterno);
    }

    public String getDetalleInterno() {
        return detalleInterno;
    }
}
