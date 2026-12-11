package securevault.nucleo.repositorio;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.comun.CriptoComun;
import securevault.nucleo.dominio.RegistroBitacora;
import securevault.nucleo.dominio.ResultadoAuditoria;
import securevault.nucleo.excepcion.OperacionExcepcion;

public final class BitacoraSeguridadRepositorio {

    public static final String HASH_GENESIS = "0000000000000000000000000000000000000000000000000000000000000000";

    private static final Logger REGISTRADOR = Logger.getLogger(BitacoraSeguridadRepositorio.class.getName());
    private static final DateTimeFormatter FORMATO_FECHA = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS");
    private static final String SELECCIONAR_COLUMNAS_CONSULTA =
            "SELECT id, fecha, id_usuario, usuario, accion, resultado, "
            + "detalle, ip_origen, hash_anterior, hash_actual FROM bitacora_seguridad ";
    private static final String ULTIMOS_REGISTROS_CONSULTA = SELECCIONAR_COLUMNAS_CONSULTA + "ORDER BY id DESC LIMIT ?";
    private static final String TODOS_REGISTROS_CONSULTA = SELECCIONAR_COLUMNAS_CONSULTA + "ORDER BY id";
    private static final String ULTIMO_HASH_CONSULTA =
            "SELECT hash_actual FROM bitacora_seguridad ORDER BY id DESC LIMIT 1";
    private static final String INSERTAR_REGISTRO_CONSULTA =
            "INSERT INTO bitacora_seguridad (fecha, id_usuario, usuario, "
            + "accion, resultado, detalle, ip_origen, hash_anterior, hash_actual) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
    private static final String SEPARADOR_HASH = "|";
    private static final String VACIO = "";
    private static final String CARACTERES_INSEGUROS = "[|\\p{Cntrl}]";
    private static final String ESPACIO = " ";
    private static final int INDICE_INICIO = 0;
    private static final int PRIMER_PARAMETRO = 1;
    private static final int PRIMERA_COLUMNA = 1;
    private static final int LONGITUD_MAXIMA_USUARIO = 30;
    private static final int LONGITUD_MAXIMA_ACCION = 40;
    private static final int LONGITUD_MAXIMA_RESULTADO = 10;
    private static final int LONGITUD_MAXIMA_DETALLE = 500;
    private static final int LONGITUD_MAXIMA_IP = 45;
    private static final String HASH_ANTERIOR_NO_COINCIDE = "El hash_anterior no coincide con el registro previo: "
            + "se borró, insertó o reordenó un registro";
    private static final String CONTENIDO_MODIFICADO =
            "El contenido del registro fue modificado: el SHA-256 recalculado no coincide";
    private static final String ESCRITURA_FALLIDA = "No se pudo escribir en la bitácora";
    private static final String LECTURA_FALLIDA = "No se pudo leer la bitácora";
    private static final String ESCRITURA_SEGURA_FALLIDA = "ESCRIBIR_BITACORA | FALLO";
    private static final Object CANDADO_ESCRITURA = new Object();

    private final ConexionBaseDatosAdministrador conexionAdministrador;

    public BitacoraSeguridadRepositorio(ConexionBaseDatosAdministrador conexionAdministrador) {
        this.conexionAdministrador = conexionAdministrador;
    }

    public static String calcularHash(RegistroBitacora registro) {
        String idUsuario = registro.getIdUsuario() == null ? VACIO : registro.getIdUsuario().toString();
        return CriptoComun.sha256Hex(registro.getHashAnterior() + SEPARADOR_HASH + registro.getFecha()
                + SEPARADOR_HASH + idUsuario + SEPARADOR_HASH + registro.getNombreUsuario()
                + SEPARADOR_HASH + registro.getAccion() + SEPARADOR_HASH + registro.getResultado()
                + SEPARADOR_HASH + registro.getDetalle() + SEPARADOR_HASH + registro.getIpOrigen());
    }

    public void registrarEvento(RegistroBitacora registro) throws OperacionExcepcion {
        RegistroBitacora registroLimpio = sanear(registro);
        synchronized (CANDADO_ESCRITURA) {
            try (Connection conexion = conexionAdministrador.abrirConexion()) {
                insertarEncadenado(conexion, registroLimpio);
            } catch (SQLException e) {
                REGISTRADOR.log(Level.SEVERE, ESCRITURA_FALLIDA, e);
                throw new OperacionExcepcion(ESCRITURA_FALLIDA, e);
            }
        }
    }

    public void registrarEventoSeguro(RegistroBitacora registro) {
        try {
            registrarEvento(registro);
        } catch (OperacionExcepcion | RuntimeException e) {
            REGISTRADOR.log(Level.SEVERE, ESCRITURA_SEGURA_FALLIDA, e);
        }
    }

    public List<RegistroBitacora> buscarUltimosRegistros(int limite) throws OperacionExcepcion {
        List<RegistroBitacora> registros = new ArrayList<>();
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(ULTIMOS_REGISTROS_CONSULTA)) {
            sentencia.setInt(PRIMER_PARAMETRO, limite);
            try (ResultSet conjuntoResultados = sentencia.executeQuery()) {
                while (conjuntoResultados.next()) {
                    registros.add(leerRegistro(conjuntoResultados));
                }
            }
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, LECTURA_FALLIDA, e);
            throw new OperacionExcepcion(LECTURA_FALLIDA, e);
        }
        Collections.reverse(registros);
        return registros;
    }

    public ResultadoAuditoria verificarCadena() throws OperacionExcepcion {
        try (Connection conexion = conexionAdministrador.abrirConexion();
                PreparedStatement sentencia = conexion.prepareStatement(TODOS_REGISTROS_CONSULTA);
                ResultSet conjuntoResultados = sentencia.executeQuery()) {
            return verificarRegistros(conjuntoResultados);
        } catch (SQLException e) {
            REGISTRADOR.log(Level.SEVERE, LECTURA_FALLIDA, e);
            throw new OperacionExcepcion(LECTURA_FALLIDA, e);
        }
    }

    private static ResultadoAuditoria verificarRegistros(ResultSet conjuntoResultados) throws SQLException {
        String hashAnteriorEsperado = HASH_GENESIS;
        long registrosRevisados = 0;
        ResultadoAuditoria resultadoAuditoria = null;
        while (resultadoAuditoria == null && conjuntoResultados.next()) {
            RegistroBitacora registro = leerRegistro(conjuntoResultados);
            registrosRevisados++;
            if (!hashAnteriorEsperado.equals(registro.getHashAnterior())) {
                resultadoAuditoria =
                        ResultadoAuditoria.rota(registrosRevisados, registro.getId(), HASH_ANTERIOR_NO_COINCIDE);
            } else if (!calcularHash(registro).equals(registro.getHashActual())) {
                resultadoAuditoria =
                        ResultadoAuditoria.rota(registrosRevisados, registro.getId(), CONTENIDO_MODIFICADO);
            }
            hashAnteriorEsperado = registro.getHashActual();
        }
        return resultadoAuditoria == null ? ResultadoAuditoria.integra(registrosRevisados) : resultadoAuditoria;
    }

    private static void insertarEncadenado(Connection conexion, RegistroBitacora registro) throws SQLException {
        conexion.setAutoCommit(false);
        try {
            registro.setHashAnterior(buscarUltimoHash(conexion));
            registro.setFecha(LocalDateTime.now().format(FORMATO_FECHA));
            registro.setHashActual(calcularHash(registro));
            insertarRegistro(conexion, registro);
            conexion.commit();
        } catch (SQLException e) {
            conexion.rollback();
            throw e;
        }
    }

    private static void insertarRegistro(Connection conexion, RegistroBitacora registro) throws SQLException {
        try (PreparedStatement sentencia = conexion.prepareStatement(INSERTAR_REGISTRO_CONSULTA)) {
            int indiceParametro = PRIMER_PARAMETRO;
            sentencia.setString(indiceParametro++, registro.getFecha());
            if (registro.getIdUsuario() == null) {
                sentencia.setNull(indiceParametro++, Types.INTEGER);
            } else {
                sentencia.setLong(indiceParametro++, registro.getIdUsuario());
            }
            sentencia.setString(indiceParametro++, registro.getNombreUsuario());
            sentencia.setString(indiceParametro++, registro.getAccion());
            sentencia.setString(indiceParametro++, registro.getResultado());
            sentencia.setString(indiceParametro++, registro.getDetalle());
            sentencia.setString(indiceParametro++, registro.getIpOrigen());
            sentencia.setString(indiceParametro++, registro.getHashAnterior());
            sentencia.setString(indiceParametro, registro.getHashActual());
            sentencia.executeUpdate();
        }
    }

    private static String buscarUltimoHash(Connection conexion) throws SQLException {
        try (PreparedStatement sentencia = conexion.prepareStatement(ULTIMO_HASH_CONSULTA);
                ResultSet conjuntoResultados = sentencia.executeQuery()) {
            return conjuntoResultados.next() ? conjuntoResultados.getString(PRIMERA_COLUMNA) : HASH_GENESIS;
        }
    }

    private static RegistroBitacora leerRegistro(ResultSet conjuntoResultados) throws SQLException {
        RegistroBitacora registro = new RegistroBitacora();
        registro.setId(conjuntoResultados.getLong("id"));
        registro.setFecha(conjuntoResultados.getString("fecha"));
        long idUsuario = conjuntoResultados.getLong("id_usuario");
        registro.setIdUsuario(conjuntoResultados.wasNull() ? null : idUsuario);
        registro.setNombreUsuario(conjuntoResultados.getString("usuario"));
        registro.setAccion(conjuntoResultados.getString("accion"));
        registro.setResultado(conjuntoResultados.getString("resultado"));
        registro.setDetalle(conjuntoResultados.getString("detalle"));
        registro.setIpOrigen(conjuntoResultados.getString("ip_origen"));
        registro.setHashAnterior(conjuntoResultados.getString("hash_anterior"));
        registro.setHashActual(conjuntoResultados.getString("hash_actual"));
        return registro;
    }

    private static RegistroBitacora sanear(RegistroBitacora registro) {
        RegistroBitacora registroLimpio = new RegistroBitacora();
        registroLimpio.setIdUsuario(registro.getIdUsuario());
        registroLimpio.setNombreUsuario(sanearTexto(registro.getNombreUsuario(), LONGITUD_MAXIMA_USUARIO));
        registroLimpio.setAccion(sanearTexto(registro.getAccion(), LONGITUD_MAXIMA_ACCION));
        registroLimpio.setResultado(sanearTexto(registro.getResultado(), LONGITUD_MAXIMA_RESULTADO));
        registroLimpio.setDetalle(sanearTexto(registro.getDetalle(), LONGITUD_MAXIMA_DETALLE));
        registroLimpio.setIpOrigen(sanearTexto(registro.getIpOrigen(), LONGITUD_MAXIMA_IP));
        return registroLimpio;
    }

    private static String sanearTexto(String valor, int longitudMaxima) {
        String valorLimpio = VACIO;
        if (valor != null) {
            valorLimpio = valor.replaceAll(CARACTERES_INSEGUROS, ESPACIO);
        }
        return valorLimpio.length() > longitudMaxima ? valorLimpio.substring(INDICE_INICIO, longitudMaxima)
                : valorLimpio;
    }
}
