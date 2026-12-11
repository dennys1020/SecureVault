package securevault.nucleo.repositorio;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public final class ConexionBaseDatosAdministrador {

    private final String url;
    private final String nombreUsuario;
    private final String contrasena;

    public ConexionBaseDatosAdministrador(String url, String nombreUsuario, String contrasena) {
        this.url = url;
        this.nombreUsuario = nombreUsuario;
        this.contrasena = contrasena;
    }

    public Connection abrirConexion() throws SQLException {
        return DriverManager.getConnection(url, nombreUsuario, contrasena);
    }
}
