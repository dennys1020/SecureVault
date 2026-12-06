package securevault.core.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;

/** Lista negra de tokens (por su jti) cerrados antes de expirar. */
public final class RepositorioTokensRevocados {

    private final ConexionBD bd;

    public RepositorioTokensRevocados(ConexionBD bd) {
        this.bd = bd;
    }

    public boolean estaRevocado(String jti) throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement consulta = conexion.prepareStatement("SELECT 1 FROM tokens_revocados WHERE jti = ?")) {
            consulta.setString(1, jti);
            try (ResultSet fila = consulta.executeQuery()) {
                return fila.next();
            }
        }
    }

    public void revocar(String jti, long idUsuario, long expira, String motivo) throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement sentencia = conexion.prepareStatement(
                     "INSERT IGNORE INTO tokens_revocados (jti, id_usuario, expira, motivo) VALUES (?, ?, ?, ?)")) {
            sentencia.setString(1, jti);
            sentencia.setLong(2, idUsuario);
            sentencia.setTimestamp(3, new Timestamp(expira));
            sentencia.setString(4, motivo);
            sentencia.executeUpdate();
        }
    }
}
