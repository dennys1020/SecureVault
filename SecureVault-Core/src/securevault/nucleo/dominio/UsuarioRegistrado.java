package securevault.nucleo.dominio;

import securevault.comun.NombreUsuario;
import securevault.comun.Rol;

public class UsuarioRegistrado {

    private long id;
    private NombreUsuario nombreUsuario;
    private Rol rol;
    private String hashContrasena;
    private String hashPin;
    private String llavePublica;
    private boolean esActivo;
    private Long bloqueadoHasta;

    public UsuarioRegistrado() {
    }

    public long getId() {
        return id;
    }

    public void setId(long id) {
        this.id = id;
    }

    public NombreUsuario getNombreUsuario() {
        return nombreUsuario;
    }

    public void setNombreUsuario(NombreUsuario nombreUsuario) {
        this.nombreUsuario = nombreUsuario;
    }

    public Rol getRol() {
        return rol;
    }

    public void setRol(Rol rol) {
        this.rol = rol;
    }

    public String getHashContrasena() {
        return hashContrasena;
    }

    public void setHashContrasena(String hashContrasena) {
        this.hashContrasena = hashContrasena;
    }

    public String getHashPin() {
        return hashPin;
    }

    public void setHashPin(String hashPin) {
        this.hashPin = hashPin;
    }

    public String getLlavePublica() {
        return llavePublica;
    }

    public void setLlavePublica(String llavePublica) {
        this.llavePublica = llavePublica;
    }

    public boolean esActivo() {
        return esActivo;
    }

    public void setActivo(boolean esActivo) {
        this.esActivo = esActivo;
    }

    public Long getBloqueadoHasta() {
        return bloqueadoHasta;
    }

    public void setBloqueadoHasta(Long bloqueadoHasta) {
        this.bloqueadoHasta = bloqueadoHasta;
    }
    public boolean estaBloqueadoEn(long ahora) {
        return bloqueadoHasta != null && bloqueadoHasta > ahora;
    }

    public boolean tieneLlavePublica() {
        return llavePublica != null;
    }
}
