package securevault.nucleo.repositorio;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.comun.NombreUsuario;
import securevault.comun.Rol;
import securevault.nucleo.dominio.UsuarioRegistrado;
import securevault.nucleo.excepcion.OperacionExcepcion;

public final class UsuarioRepositorio {

    private static final Logger REGISTRADOR = Logger.getLogger(UsuarioRepositorio.class.getName());
    private static final String SELECCIONAR_USUARIO_CONSULTA = "SELECT u.id, u.nombre_usuario, r.nombre AS rol, "
            + "u.hash_contrasena, u.hash_pin, u.llave_publica, u.activo, u.bloqueado_hasta "
            + "FROM usuarios u JOIN roles r ON r.id = u.id_rol ";
    private static final String USUARIO_POR_NOMBRE_CONSULTA = SELECCIONAR_USUARIO_CONSULTA
            + "WHERE u.nombre_usuario = ?";
    private static final String USUARIO_POR_ID_CONSULTA = SELECCIONAR_USUARIO_CONSULTA + "WHERE u.id = ?";
    private static final String INTENTO_FALLIDO_CONSULTA = "UPDATE usuarios SET bloqueado_hasta = "
            + "CASE WHEN intentos_fallidos + 1 >= ? THEN ? ELSE bloqueado_hasta END, "
            + "intentos_fallidos = intentos_fallidos + 1 WHERE id = ?";
    private static final String REINICIAR_INTENTOS_CONSULTA =
            "UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE id = ?";
    private static final String GUARDAR_LLAVE_CONSULTA =
            "UPDATE usuarios SET llave_publica = ? WHERE id = ? AND llave_publica IS NULL";
    private static final int PRIMER_PARAMETRO = 1;
    private static final int UNA_FILA = 1;
    private static final String LECTURA_FALLIDA = "No se pudo consultar el usuario";
    private static final String ESCRITURA_FALLIDA = "No se pudo actualizar el usuario";

    private final ConexionBaseDatosAdministrador conexionAdministrador;

    public UsuarioRepositorio(ConexionBaseDatosAdministrador conexionAdministrador) {
        this.conexionAdministrador = conexionAdministrador;
    }

    public Optional<UsuarioRegistrado> buscarPorNombreUsuario(NombreUsuario nombreUsuario) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(USUARIO_POR_NOMBRE_CONSULTA)) {
            sentencia.setString(PRIMER_PARAMETRO, nombreUsuario.getValor());
            return leerUsuario(sentencia);
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, LECTURA_FALLIDA, e);
            throw new OperacionExcepcion(LECTURA_FALLIDA, e);
        }
    }

    public Optional<UsuarioRegistrado> buscarPorId(long idUsuario) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(USUARIO_POR_ID_CONSULTA)) {
            sentencia.setLong(PRIMER_PARAMETRO, idUsuario);
            return leerUsuario(sentencia);
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, LECTURA_FALLIDA, e);
            throw new OperacionExcepcion(LECTURA_FALLIDA, e);
        }
    }

    public void registrarIntentoFallido(long idUsuario, int intentosMaximos,
            Timestamp bloquearHasta) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(INTENTO_FALLIDO_CONSULTA)) {
            int indiceParametro = PRIMER_PARAMETRO;
            sentencia.setInt(indiceParametro++, intentosMaximos);
            sentencia.setTimestamp(indiceParametro++, bloquearHasta);
            sentencia.setLong(indiceParametro, idUsuario);
            sentencia.executeUpdate();
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, ESCRITURA_FALLIDA, e);
            throw new OperacionExcepcion(ESCRITURA_FALLIDA, e);
        }
    }

    public void reiniciarIntentosFallidos(long idUsuario) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(REINICIAR_INTENTOS_CONSULTA)) {
            sentencia.setLong(PRIMER_PARAMETRO, idUsuario);
            sentencia.executeUpdate();
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, ESCRITURA_FALLIDA, e);
            throw new OperacionExcepcion(ESCRITURA_FALLIDA, e);
        }
    }

    public boolean guardarLlavePublicaSiFalta(long idUsuario, String llavePublicaBase64) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(GUARDAR_LLAVE_CONSULTA)) {
            int indiceParametro = PRIMER_PARAMETRO;
            sentencia.setString(indiceParametro++, llavePublicaBase64);
            sentencia.setLong(indiceParametro, idUsuario);
            return sentencia.executeUpdate() == UNA_FILA;
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, ESCRITURA_FALLIDA, e);
            throw new OperacionExcepcion(ESCRITURA_FALLIDA, e);
        }
    }

    private static Optional<UsuarioRegistrado> leerUsuario(PreparedStatement sentencia) throws SQLException {
        Optional<UsuarioRegistrado> usuarioEncontrado = Optional.empty();
        try (ResultSet conjuntoResultados = sentencia.executeQuery()) {
            if (conjuntoResultados.next()) {
                UsuarioRegistrado usuario = new UsuarioRegistrado();
                usuario.setId(conjuntoResultados.getLong("id"));
                usuario.setNombreUsuario(new NombreUsuario(conjuntoResultados.getString("nombre_usuario")));
                usuario.setRol(Rol.desdeCodigo(conjuntoResultados.getString("rol")));
                usuario.setHashContrasena(conjuntoResultados.getString("hash_contrasena"));
                usuario.setHashPin(conjuntoResultados.getString("hash_pin"));
                usuario.setLlavePublica(conjuntoResultados.getString("llave_publica"));
                usuario.setActivo(conjuntoResultados.getBoolean("activo"));
                Timestamp bloqueadoHasta = conjuntoResultados.getTimestamp("bloqueado_hasta");
                usuario.setBloqueadoHasta(bloqueadoHasta == null ? null : bloqueadoHasta.getTime());
                usuarioEncontrado = Optional.of(usuario);
            }
        }
        return usuarioEncontrado;
    }
}
