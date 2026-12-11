package securevault.comun;

public final class ExcepcionValidacion extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public ExcepcionValidacion(String mensaje) {
        super(mensaje);
    }
}
