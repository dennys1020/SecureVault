package securevault.core.dominio;

/**
 * Un dato de entrada no cumple la regla de su primitiva de dominio.
 * El mensaje es seguro de mostrar al cliente: nunca incluye el valor recibido.
 */
public final class ExcepcionValidacion extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public ExcepcionValidacion(String mensaje) {
        super(mensaje);
    }
}
