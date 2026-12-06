package securevault.core.datos;

/** Una fila de bitacora_seguridad. */
public final class RegistroBitacora {

    private final long id;
    private final String fecha;
    private final Long idUsuario;
    private final String usuario;
    private final String accion;
    private final String resultado;
    private final String detalle;
    private final String ipOrigen;
    private final String hashAnterior;
    private final String hashActual;

    RegistroBitacora(long id, String fecha, Long idUsuario, String usuario, String accion, String resultado,
                     String detalle, String ipOrigen, String hashAnterior, String hashActual) {
        this.id = id;
        this.fecha = fecha;
        this.idUsuario = idUsuario;
        this.usuario = usuario;
        this.accion = accion;
        this.resultado = resultado;
        this.detalle = detalle;
        this.ipOrigen = ipOrigen;
        this.hashAnterior = hashAnterior;
        this.hashActual = hashActual;
    }

    public long id() { return id; }
    public String fecha() { return fecha; }
    public Long idUsuario() { return idUsuario; }
    public String usuario() { return usuario; }
    public String accion() { return accion; }
    public String resultado() { return resultado; }
    public String detalle() { return detalle; }
    public String ipOrigen() { return ipOrigen; }
    public String hashAnterior() { return hashAnterior; }
    public String hashActual() { return hashActual; }
}
