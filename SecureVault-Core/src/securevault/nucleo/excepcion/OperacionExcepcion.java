package securevault.nucleo.excepcion;

public class OperacionExcepcion extends Exception {

    private static final long serialVersionUID = 1L;

    public OperacionExcepcion(String mensaje, Throwable causa) {
        super(mensaje, causa);
    }
}
