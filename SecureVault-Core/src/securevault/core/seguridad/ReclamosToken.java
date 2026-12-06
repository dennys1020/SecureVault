package securevault.core.seguridad;

import securevault.core.dominio.NombreUsuario;
import securevault.core.dominio.Rol;

/** Contenido verificado de un token de acceso. */
public final class ReclamosToken {

    private final String token;
    private final String jti;
    private final long idUsuario;
    private final NombreUsuario usuario;
    private final Rol rol;
    private final long expira;

    public ReclamosToken(String token, String jti, long idUsuario, NombreUsuario usuario, Rol rol, long expira) {
        this.token = token;
        this.jti = jti;
        this.idUsuario = idUsuario;
        this.usuario = usuario;
        this.rol = rol;
        this.expira = expira;
    }

    public String token() {
        return token;
    }

    public String jti() {
        return jti;
    }

    public long idUsuario() {
        return idUsuario;
    }

    public NombreUsuario usuario() {
        return usuario;
    }

    public Rol rol() {
        return rol;
    }

    public long expira() {
        return expira;
    }
}
