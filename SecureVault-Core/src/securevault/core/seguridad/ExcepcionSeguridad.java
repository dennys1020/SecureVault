package securevault.core.seguridad;

/**
 * Un control de seguridad rechazó la petición.
 * getMessage() es el texto genérico que ve el cliente; el detalle interno solo va a la bitácora.
 */
public final class ExcepcionSeguridad extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String detalleInterno;

    public ExcepcionSeguridad(String mensajePublico, String detalleInterno) {
        super(mensajePublico);
        this.detalleInterno = detalleInterno;
    }

    public String getDetalleInterno() {
        return detalleInterno;
    }
}
