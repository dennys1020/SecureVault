package securevault.comun;

public final class ValidacionExcepcion extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public ValidacionExcepcion(String mensaje) {
        super(mensaje);
    }
}
