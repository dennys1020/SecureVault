package securevault.core.datos;

import securevault.core.dominio.NombreUsuario;
import securevault.core.dominio.Rol;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;

/** Consultas a usuarios y roles. Todas con PreparedStatement (sin concatenar SQL). */
public final class RepositorioUsuarios {

    private static final String SELECCION = "SELECT u.id, u.nombre_usuario, r.nombre AS rol, u.hash_contrasena, "
            + "u.hash_pin, u.llave_publica, u.activo, u.bloqueado_hasta "
            + "FROM usuarios u JOIN roles r ON r.id = u.id_rol ";

    private final ConexionBD bd;

    public RepositorioUsuarios(ConexionBD bd) {
        this.bd = bd;
    }

    public UsuarioRegistrado buscarPorNombre(NombreUsuario nombre) throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement consulta = conexion.prepareStatement(SELECCION + "WHERE u.nombre_usuario = ?")) {
            consulta.setString(1, nombre.valor());
            return leerUno(consulta);
        }
    }

    public UsuarioRegistrado buscarPorId(long id) throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement consulta = conexion.prepareStatement(SELECCION + "WHERE u.id = ?")) {
            consulta.setLong(1, id);
            return leerUno(consulta);
        }
    }

    /** Suma un intento fallido y bloquea la cuenta al llegar al máximo. bloqueado_hasta va primero porque MySQL evalúa el SET de izquierda a derecha. */
    public void registrarIntentoFallido(long id, int maximoIntentos, Timestamp bloquearHasta) throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement sentencia = conexion.prepareStatement(
                     "UPDATE usuarios SET bloqueado_hasta = CASE WHEN intentos_fallidos + 1 >= ? THEN ? "
                             + "ELSE bloqueado_hasta END, intentos_fallidos = intentos_fallidos + 1 WHERE id = ?")) {
            sentencia.setInt(1, maximoIntentos);
            sentencia.setTimestamp(2, bloquearHasta);
            sentencia.setLong(3, id);
            sentencia.executeUpdate();
        }
    }

    public void reiniciarIntentos(long id) throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement sentencia = conexion.prepareStatement(
                     "UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE id = ?")) {
            sentencia.setLong(1, id);
            sentencia.executeUpdate();
        }
    }

    /** Registra la llave pública solo si el usuario aún no tiene una. Devuelve false si ya existía. */
    public boolean guardarLlaveSiNoExiste(long id, String llaveBase64) throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement sentencia = conexion.prepareStatement(
                     "UPDATE usuarios SET llave_publica = ? WHERE id = ? AND llave_publica IS NULL")) {
            sentencia.setString(1, llaveBase64);
            sentencia.setLong(2, id);
            return sentencia.executeUpdate() == 1;
        }
    }

    private static UsuarioRegistrado leerUno(PreparedStatement consulta) throws SQLException {
        try (ResultSet fila = consulta.executeQuery()) {
            if (!fila.next()) {
                return null;
            }
            Timestamp bloqueo = fila.getTimestamp("bloqueado_hasta");
            return new UsuarioRegistrado(
                    fila.getLong("id"),
                    new NombreUsuario(fila.getString("nombre_usuario")),
                    Rol.desdeTexto(fila.getString("rol")),
                    fila.getString("hash_contrasena"),
                    fila.getString("hash_pin"),
                    fila.getString("llave_publica"),
                    fila.getBoolean("activo"),
                    bloqueo == null ? null : bloqueo.getTime());
        }
    }
}
