package securevault.nucleo.repositorio;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.nucleo.dominio.TokenRevocado;
import securevault.nucleo.excepcion.OperacionExcepcion;

public final class TokenRevocadoRepositorio {

    private static final Logger REGISTRADOR = Logger.getLogger(TokenRevocadoRepositorio.class.getName());
    private static final String TOKEN_REVOCADO_CONSULTA = "SELECT 1 FROM tokens_revocados WHERE jti = ?";
    private static final String REVOCAR_TOKEN_CONSULTA =
            "INSERT IGNORE INTO tokens_revocados (jti, id_usuario, expira, motivo) VALUES (?, ?, ?, ?)";
    private static final int PRIMER_PARAMETRO = 1;
    private static final String LECTURA_FALLIDA = "No se pudo consultar la lista de tokens revocados";
    private static final String ESCRITURA_FALLIDA = "No se pudo revocar el token";

    private final ConexionBaseDatosAdministrador conexionAdministrador;

    public TokenRevocadoRepositorio(ConexionBaseDatosAdministrador conexionAdministrador) {
        this.conexionAdministrador = conexionAdministrador;
    }

    public boolean estaRevocado(String idToken) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(TOKEN_REVOCADO_CONSULTA)) {
            sentencia.setString(PRIMER_PARAMETRO, idToken);
            try (ResultSet conjuntoResultados = sentencia.executeQuery()) {
                return conjuntoResultados.next();
            }
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, LECTURA_FALLIDA, e);
            throw new OperacionExcepcion(LECTURA_FALLIDA, e);
        }
    }

    public void revocarToken(TokenRevocado tokenRevocado) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(REVOCAR_TOKEN_CONSULTA)) {
            int indiceParametro = PRIMER_PARAMETRO;
            sentencia.setString(indiceParametro++, tokenRevocado.getIdToken());
            sentencia.setLong(indiceParametro++, tokenRevocado.getIdUsuario());
            sentencia.setTimestamp(indiceParametro++, new Timestamp(tokenRevocado.getExpiraEn()));
            sentencia.setString(indiceParametro, tokenRevocado.getMotivo());
            sentencia.executeUpdate();
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, ESCRITURA_FALLIDA, e);
            throw new OperacionExcepcion(ESCRITURA_FALLIDA, e);
        }
    }
}
