package securevault.core.datos;

import securevault.core.dominio.Decision;
import securevault.core.dominio.Monto;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/** Consultas a la tabla ordenes. */
public final class RepositorioOrdenes {

    private static final String COLUMNAS = "SELECT o.id, o.id_solicitante, s.nombre_usuario AS solicitante, "
            + "s.llave_publica AS llave_solicitante, o.monto, o.beneficiario_cifrado, o.descripcion_cifrada, "
            + "o.hash_documento, o.marca_tiempo, o.firma_solicitante, o.estado, a.nombre_usuario AS autorizador, "
            + "DATE_FORMAT(o.fecha_creacion, '%Y-%m-%d %H:%i:%s') AS fecha_creacion, "
            + "DATE_FORMAT(o.fecha_decision, '%Y-%m-%d %H:%i:%s') AS fecha_decision";
    private static final String ORIGEN = " FROM ordenes o JOIN usuarios s ON s.id = o.id_solicitante "
            + "LEFT JOIN usuarios a ON a.id = o.id_autorizador ";

    private final ConexionBD bd;

    public RepositorioOrdenes(ConexionBD bd) {
        this.bd = bd;
    }

    public long insertar(long idSolicitante, Monto monto, String beneficiarioCifrado, String descripcionCifrada,
                         String documentoCifrado, String hashDocumento, long marcaTiempo, String firmaBase64,
                         String huellaFirma) throws SQLException {
        String sql = "INSERT INTO ordenes (id_solicitante, monto, beneficiario_cifrado, descripcion_cifrada, "
                + "documento_cifrado, hash_documento, marca_tiempo, firma_solicitante, huella_firma) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
        try (Connection conexion = bd.abrir();
             PreparedStatement sentencia = conexion.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            sentencia.setLong(1, idSolicitante);
            sentencia.setBigDecimal(2, monto.valor());
            sentencia.setString(3, beneficiarioCifrado);
            sentencia.setString(4, descripcionCifrada);
            sentencia.setString(5, documentoCifrado);
            sentencia.setString(6, hashDocumento);
            sentencia.setLong(7, marcaTiempo);
            sentencia.setString(8, firmaBase64);
            sentencia.setString(9, huellaFirma);
            sentencia.executeUpdate();
            try (ResultSet llaves = sentencia.getGeneratedKeys()) {
                llaves.next();
                return llaves.getLong(1);
            }
        }
    }

    public List<OrdenAlmacenada> listarPorSolicitante(long idSolicitante) throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement consulta = conexion.prepareStatement(
                     COLUMNAS + ORIGEN + "WHERE o.id_solicitante = ? ORDER BY o.id DESC LIMIT 200")) {
            consulta.setLong(1, idSolicitante);
            return leerVarias(consulta);
        }
    }

    public List<OrdenAlmacenada> listarPendientes() throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement consulta = conexion.prepareStatement(
                     COLUMNAS + ORIGEN + "WHERE o.estado = 'PENDIENTE' ORDER BY o.id LIMIT 200")) {
            return leerVarias(consulta);
        }
    }

    public OrdenAlmacenada obtenerCompleta(long id) throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement consulta = conexion.prepareStatement(
                     COLUMNAS + ", o.documento_cifrado" + ORIGEN + "WHERE o.id = ?")) {
            consulta.setLong(1, id);
            try (ResultSet fila = consulta.executeQuery()) {
                return fila.next() ? leer(fila, fila.getString("documento_cifrado")) : null;
            }
        }
    }

    /**
     * Registra la decisión solo si la orden sigue PENDIENTE y quien decide no es quien la creó
     * (segregación de funciones también en la propia sentencia SQL). Devuelve las filas afectadas.
     */
    public int registrarDecision(long idOrden, long idAutorizador, Decision decision, long marcaTiempo,
                                 String firmaBase64) throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement sentencia = conexion.prepareStatement(
                     "UPDATE ordenes SET estado = ?, id_autorizador = ?, marca_tiempo_decision = ?, "
                             + "firma_autorizador = ?, fecha_decision = NOW() "
                             + "WHERE id = ? AND estado = 'PENDIENTE' AND id_solicitante <> ?")) {
            sentencia.setString(1, decision.name());
            sentencia.setLong(2, idAutorizador);
            sentencia.setLong(3, marcaTiempo);
            sentencia.setString(4, firmaBase64);
            sentencia.setLong(5, idOrden);
            sentencia.setLong(6, idAutorizador);
            return sentencia.executeUpdate();
        }
    }

    private static List<OrdenAlmacenada> leerVarias(PreparedStatement consulta) throws SQLException {
        List<OrdenAlmacenada> ordenes = new ArrayList<>();
        try (ResultSet fila = consulta.executeQuery()) {
            while (fila.next()) {
                ordenes.add(leer(fila, null));
            }
        }
        return ordenes;
    }

    private static OrdenAlmacenada leer(ResultSet fila, String documentoCifrado) throws SQLException {
        return new OrdenAlmacenada(
                fila.getLong("id"),
                fila.getLong("id_solicitante"),
                fila.getString("solicitante"),
                fila.getString("llave_solicitante"),
                fila.getBigDecimal("monto"),
                fila.getString("beneficiario_cifrado"),
                fila.getString("descripcion_cifrada"),
                documentoCifrado,
                fila.getString("hash_documento"),
                fila.getLong("marca_tiempo"),
                fila.getString("firma_solicitante"),
                fila.getString("estado"),
                fila.getString("autorizador"),
                fila.getString("fecha_creacion"),
                fila.getString("fecha_decision"));
    }
}
