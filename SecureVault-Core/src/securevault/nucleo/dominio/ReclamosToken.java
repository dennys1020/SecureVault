package securevault.nucleo.dominio;

import securevault.comun.NombreUsuario;
import securevault.comun.Rol;

public class ReclamosToken {

    private String token;
    private String idToken;
    private long idUsuario;
    private NombreUsuario nombreUsuario;
    private Rol rol;
    private long expiraEn;

    public ReclamosToken() {
    }

    public String getToken() {
        return token;
    }

    public void setToken(String token) {
        this.token = token;
    }

    public String getIdToken() {
        return idToken;
    }

    public void setIdToken(String idToken) {
        this.idToken = idToken;
    }

    public long getIdUsuario() {
        return idUsuario;
    }

    public void setIdUsuario(long idUsuario) {
        this.idUsuario = idUsuario;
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

    public long getExpiraEn() {
        return expiraEn;
    }

    public void setExpiraEn(long expiraEn) {
        this.expiraEn = expiraEn;
    }
}
