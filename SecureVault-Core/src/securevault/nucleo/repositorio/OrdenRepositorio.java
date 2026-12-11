package securevault.nucleo.repositorio;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.nucleo.dominio.DecisionOrden;
import securevault.nucleo.dominio.OrdenAlmacenada;
import securevault.nucleo.excepcion.OperacionExcepcion;
import securevault.nucleo.excepcion.RegistroDuplicadoExcepcion;

public final class OrdenRepositorio {

    private static final Logger REGISTRADOR = Logger.getLogger(OrdenRepositorio.class.getName());
    private static final String SELECCIONAR_COLUMNAS_CONSULTA = "SELECT o.id, o.id_solicitante, "
            + "s.nombre_usuario AS solicitante, s.llave_publica AS llave_solicitante, o.monto, "
            + "o.beneficiario_cifrado, o.descripcion_cifrada, o.hash_documento, o.marca_tiempo, "
            + "o.firma_solicitante, o.estado, a.nombre_usuario AS autorizador, "
            + "DATE_FORMAT(o.fecha_creacion, '%Y-%m-%d %H:%i:%s') AS fecha_creacion, "
            + "DATE_FORMAT(o.fecha_decision, '%Y-%m-%d %H:%i:%s') AS fecha_decision";
    private static final String DESDE_CONSULTA = " FROM ordenes o JOIN usuarios s ON s.id = o.id_solicitante "
            + "LEFT JOIN usuarios a ON a.id = o.id_autorizador ";
    private static final String ORDENES_POR_SOLICITANTE_CONSULTA = SELECCIONAR_COLUMNAS_CONSULTA + DESDE_CONSULTA
            + "WHERE o.id_solicitante = ? ORDER BY o.id DESC LIMIT 200";
    private static final String ORDENES_PENDIENTES_CONSULTA = SELECCIONAR_COLUMNAS_CONSULTA + DESDE_CONSULTA
            + "WHERE o.estado = 'PENDIENTE' ORDER BY o.id LIMIT 200";
    private static final String ORDEN_COMPLETA_CONSULTA = SELECCIONAR_COLUMNAS_CONSULTA + ", o.documento_cifrado"
            + DESDE_CONSULTA
            + "WHERE o.id = ?";
    private static final String INSERTAR_ORDEN_CONSULTA = "INSERT INTO ordenes (id_solicitante, monto, "
            + "beneficiario_cifrado, descripcion_cifrada, documento_cifrado, hash_documento, marca_tiempo, "
            + "firma_solicitante, huella_firma) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
    private static final String DECISION_CONSULTA = "UPDATE ordenes SET estado = ?, id_autorizador = ?, "
            + "marca_tiempo_decision = ?, firma_autorizador = ?, fecha_decision = NOW() "
            + "WHERE id = ? AND estado = 'PENDIENTE' AND id_solicitante <> ?";
    private static final String COLUMNA_DOCUMENTO = "documento_cifrado";
    private static final int PRIMER_PARAMETRO = 1;
    private static final int PRIMERA_COLUMNA = 1;
    private static final int UNA_FILA = 1;
    private static final String INSERCION_FALLIDA = "No se pudo registrar la orden";
    private static final String ORDEN_DUPLICADA = "La firma de la orden ya fue registrada";
    private static final String LECTURA_FALLIDA = "No se pudieron leer las órdenes";
    private static final String DECISION_FALLIDA = "No se pudo registrar la decisión";

    private final ConexionBaseDatosAdministrador conexionAdministrador;

    public OrdenRepositorio(ConexionBaseDatosAdministrador conexionAdministrador) {
        this.conexionAdministrador = conexionAdministrador;
    }

    public long insertarOrden(OrdenAlmacenada orden) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(INSERTAR_ORDEN_CONSULTA,
                        Statement.RETURN_GENERATED_KEYS)) {
            int indiceParametro = PRIMER_PARAMETRO;
            sentencia.setLong(indiceParametro++, orden.getIdSolicitante());
            sentencia.setBigDecimal(indiceParametro++, orden.getMonto());
            sentencia.setString(indiceParametro++, orden.getBeneficiarioCifrado());
            sentencia.setString(indiceParametro++, orden.getDescripcionCifrada());
            sentencia.setString(indiceParametro++, orden.getDocumentoCifrado());
            sentencia.setString(indiceParametro++, orden.getHashDocumento());
            sentencia.setLong(indiceParametro++, orden.getMarcaTiempo());
            sentencia.setString(indiceParametro++, orden.getFirmaSolicitante());
            sentencia.setString(indiceParametro, orden.getHuellaFirma());
            sentencia.executeUpdate();
            try (ResultSet llavesGeneradas = sentencia.getGeneratedKeys()) {
                llavesGeneradas.next();
                return llavesGeneradas.getLong(PRIMERA_COLUMNA);
            }
        } catch (SQLIntegrityConstraintViolationException e) {
            REGISTRADOR.log(Level.WARNING, ORDEN_DUPLICADA, e);
            throw new RegistroDuplicadoExcepcion(ORDEN_DUPLICADA, e);
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, INSERCION_FALLIDA, e);
            throw new OperacionExcepcion(INSERCION_FALLIDA, e);
        }
    }

    public List<OrdenAlmacenada> buscarPorSolicitante(long idSolicitante) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(ORDENES_POR_SOLICITANTE_CONSULTA)) {
            sentencia.setLong(PRIMER_PARAMETRO, idSolicitante);
            return leerOrdenes(sentencia);
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, LECTURA_FALLIDA, e);
            throw new OperacionExcepcion(LECTURA_FALLIDA, e);
        }
    }

    public List<OrdenAlmacenada> buscarOrdenesPendientes() throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(ORDENES_PENDIENTES_CONSULTA)) {
            return leerOrdenes(sentencia);
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, LECTURA_FALLIDA, e);
            throw new OperacionExcepcion(LECTURA_FALLIDA, e);
        }
    }

    public Optional<OrdenAlmacenada> buscarOrdenCompleta(long idOrden) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(ORDEN_COMPLETA_CONSULTA)) {
            sentencia.setLong(PRIMER_PARAMETRO, idOrden);
            Optional<OrdenAlmacenada> ordenEncontrada = Optional.empty();
            try (ResultSet conjuntoResultados = sentencia.executeQuery()) {
                if (conjuntoResultados.next()) {
                    OrdenAlmacenada orden = leerOrden(conjuntoResultados);
                    orden.setDocumentoCifrado(conjuntoResultados.getString(COLUMNA_DOCUMENTO));
                    ordenEncontrada = Optional.of(orden);
                }
            }
            return ordenEncontrada;
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, LECTURA_FALLIDA, e);
            throw new OperacionExcepcion(LECTURA_FALLIDA, e);
        }
    }

    public boolean registrarDecision(DecisionOrden decision) throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(DECISION_CONSULTA)) {
            int indiceParametro = PRIMER_PARAMETRO;
            sentencia.setString(indiceParametro++, decision.getDecision().getCodigo());
            sentencia.setLong(indiceParametro++, decision.getIdAutorizador());
            sentencia.setLong(indiceParametro++, decision.getMarcaTiempo());
            sentencia.setString(indiceParametro++, decision.getFirma());
            sentencia.setLong(indiceParametro++, decision.getIdOrden());
            sentencia.setLong(indiceParametro, decision.getIdAutorizador());
            return sentencia.executeUpdate() == UNA_FILA;
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, DECISION_FALLIDA, e);
            throw new OperacionExcepcion(DECISION_FALLIDA, e);
        }
    }

    private static List<OrdenAlmacenada> leerOrdenes(PreparedStatement sentencia) throws SQLException {
        List<OrdenAlmacenada> ordenes = new ArrayList<>();
        try (ResultSet conjuntoResultados = sentencia.executeQuery()) {
            while (conjuntoResultados.next()) {
                ordenes.add(leerOrden(conjuntoResultados));
            }
        }
        return ordenes;
    }

    private static OrdenAlmacenada leerOrden(ResultSet conjuntoResultados) throws SQLException {
        OrdenAlmacenada orden = new OrdenAlmacenada();
        orden.setId(conjuntoResultados.getLong("id"));
        orden.setIdSolicitante(conjuntoResultados.getLong("id_solicitante"));
        orden.setSolicitante(conjuntoResultados.getString("solicitante"));
        orden.setLlavePublicaSolicitante(conjuntoResultados.getString("llave_solicitante"));
        orden.setMonto(conjuntoResultados.getBigDecimal("monto"));
        orden.setBeneficiarioCifrado(conjuntoResultados.getString("beneficiario_cifrado"));
        orden.setDescripcionCifrada(conjuntoResultados.getString("descripcion_cifrada"));
        orden.setHashDocumento(conjuntoResultados.getString("hash_documento"));
        orden.setMarcaTiempo(conjuntoResultados.getLong("marca_tiempo"));
        orden.setFirmaSolicitante(conjuntoResultados.getString("firma_solicitante"));
        orden.setEstado(conjuntoResultados.getString("estado"));
        orden.setAutorizador(conjuntoResultados.getString("autorizador"));
        orden.setCreadaEn(conjuntoResultados.getString("fecha_creacion"));
        orden.setDecididaEn(conjuntoResultados.getString("fecha_decision"));
        return orden;
    }
}
