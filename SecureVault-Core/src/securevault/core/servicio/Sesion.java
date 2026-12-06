package securevault.core.servicio;

import securevault.core.dominio.NombreUsuario;
import securevault.core.dominio.Rol;

/** Usuario ya autenticado por un token válido, no revocado y vigente en la BD. */
public final class Sesion {

    private final long idUsuario;
    private final NombreUsuario usuario;
    private final Rol rol;
    private final String jti;
    private final long expira;
    private final String ip;

    Sesion(long idUsuario, NombreUsuario usuario, Rol rol, String jti, long expira, String ip) {
        this.idUsuario = idUsuario;
        this.usuario = usuario;
        this.rol = rol;
        this.jti = jti;
        this.expira = expira;
        this.ip = ip;
    }

    public long idUsuario() { return idUsuario; }
    public NombreUsuario usuario() { return usuario; }
    public Rol rol() { return rol; }
    public String jti() { return jti; }
    public long expira() { return expira; }
    public String ip() { return ip; }
}
