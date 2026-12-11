package securevault.comun;

public final class PeticionRecibida implements AutoCloseable {

    private final Mensaje mensaje;
    private final ContextoSesion contexto;

    PeticionRecibida(Mensaje mensaje, ContextoSesion contexto) {
        this.mensaje = mensaje;
        this.contexto = contexto;
    }

    public Mensaje getMessage() {
        return mensaje;
    }

    public ContextoSesion getContexto() {
        return contexto;
    }

    @Override
    public void close() {
        mensaje.limpiar();
        contexto.close();
    }
}
