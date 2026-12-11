package securevault.nucleo.dominio;

public class RegistroBitacora {

    public static final String RESULTADO_EXITO = "EXITO";
    public static final String RESULTADO_RECHAZO = "RECHAZO";
    public static final String RESULTADO_FALLO = "FALLO";
    public static final String RESULTADO_ALERTA = "ALERTA";
    public static final String USUARIO_ANONIMO = "-";
    public static final String USUARIO_SISTEMA = "SISTEMA";

    private long id;
    private String fecha;
    private Long idUsuario;
    private String nombreUsuario;
    private String accion;
    private String resultado;
    private String detalle;
    private String ipOrigen;
    private String hashAnterior;
    private String hashActual;

    public RegistroBitacora() {
    }

    public long getId() {
        return id;
    }

    public void setId(long id) {
        this.id = id;
    }

    public String getFecha() {
        return fecha;
    }

    public void setFecha(String fecha) {
        this.fecha = fecha;
    }

    public Long getIdUsuario() {
        return idUsuario;
    }

    public void setIdUsuario(Long idUsuario) {
        this.idUsuario = idUsuario;
    }

    public String getNombreUsuario() {
        return nombreUsuario;
    }

    public void setNombreUsuario(String nombreUsuario) {
        this.nombreUsuario = nombreUsuario;
    }

    public String getAccion() {
        return accion;
    }

    public void setAccion(String accion) {
        this.accion = accion;
    }

    public String getResultado() {
        return resultado;
    }

    public void setResultado(String resultado) {
        this.resultado = resultado;
    }

    public String getDetalle() {
        return detalle;
    }

    public void setDetalle(String detalle) {
        this.detalle = detalle;
    }

    public String getIpOrigen() {
        return ipOrigen;
    }

    public void setIpOrigen(String ipOrigen) {
        this.ipOrigen = ipOrigen;
    }

    public String getHashAnterior() {
        return hashAnterior;
    }

    public void setHashAnterior(String hashAnterior) {
        this.hashAnterior = hashAnterior;
    }

    public String getHashActual() {
        return hashActual;
    }

    public void setHashActual(String hashActual) {
        this.hashActual = hashActual;
    }
    public static RegistroBitacora paraSesion(Sesion sesion, String accion, String detalle) {
        RegistroBitacora registro = new RegistroBitacora();
        registro.setIdUsuario(sesion.getIdUsuario());
        registro.setNombreUsuario(sesion.getNombreUsuario().getValor());
        registro.setAccion(accion);
        registro.setResultado(RESULTADO_EXITO);
        registro.setDetalle(detalle);
        registro.setIpOrigen(sesion.getIpOrigen());
        return registro;
    }

    public static RegistroBitacora paraAnonimo(String accion, String detalle, String ipOrigen) {
        RegistroBitacora registro = new RegistroBitacora();
        registro.setNombreUsuario(USUARIO_ANONIMO);
        registro.setAccion(accion);
        registro.setResultado(RESULTADO_RECHAZO);
        registro.setDetalle(detalle);
        registro.setIpOrigen(ipOrigen);
        return registro;
    }
}
