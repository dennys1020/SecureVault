package securevault.nucleo.excepcion;

public class RegistroDuplicadoExcepcion extends OperacionExcepcion {

    private static final long serialVersionUID = 1L;

    public RegistroDuplicadoExcepcion(String mensaje, Throwable causa) {
        super(mensaje, causa);
    }
}
