package securevault.core.datos;

import securevault.core.dominio.NombreUsuario;
import securevault.core.dominio.Rol;

/** Fila de la tabla usuarios unida con su rol. */
public final class UsuarioRegistrado {

    private final long id;
    private final NombreUsuario nombre;
    private final Rol rol;
    private final String hashContrasena;
    private final String hashPin;
    private final String llavePublica;
    private final boolean activo;
    private final Long bloqueadoHasta;

    UsuarioRegistrado(long id, NombreUsuario nombre, Rol rol, String hashContrasena, String hashPin,
                      String llavePublica, boolean activo, Long bloqueadoHasta) {
        this.id = id;
        this.nombre = nombre;
        this.rol = rol;
        this.hashContrasena = hashContrasena;
        this.hashPin = hashPin;
        this.llavePublica = llavePublica;
        this.activo = activo;
        this.bloqueadoHasta = bloqueadoHasta;
    }

    public long id() {
        return id;
    }

    public NombreUsuario nombre() {
        return nombre;
    }

    public Rol rol() {
        return rol;
    }

    public String hashContrasena() {
        return hashContrasena;
    }

    public String hashPin() {
        return hashPin;
    }

    /** Llave pública X.509 en Base64, o null si el usuario todavía no la registra. */
    public String llavePublica() {
        return llavePublica;
    }

    public boolean activo() {
        return activo;
    }

    public boolean bloqueadoEn(long ahora) {
        return bloqueadoHasta != null && bloqueadoHasta > ahora;
    }
}
