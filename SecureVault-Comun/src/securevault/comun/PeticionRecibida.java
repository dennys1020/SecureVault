package securevault.comun;

/**
 * Petición del cliente ya verificada y descifrada por el proxy, junto con el contexto necesario para cifrar
 * su respuesta.
 * Al cerrarla se borran el mensaje (contraseña, PIN) y la llave de sesión.
 */
public final class PeticionRecibida implements AutoCloseable {

    private final Mensaje mensaje;
    private final ContextoSesion contexto;

    PeticionRecibida(Mensaje mensaje, ContextoSesion contexto) {
        this.mensaje = mensaje;
        this.contexto = contexto;
    }

    public Mensaje mensaje() {
        return mensaje;
    }

    public ContextoSesion contexto() {
        return contexto;
    }

    @Override
    public void close() {
        mensaje.limpiar();
        contexto.close();
    }
}
