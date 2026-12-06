package securevault.core.datos;

import securevault.core.seguridad.Cripto;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Bitácora encadenada con SHA-256:
 *   hash_actual = SHA-256(hash_anterior|fecha|id_usuario|usuario|accion|resultado|detalle|ip_origen)
 * El primer registro usa como hash_anterior 64 ceros. Modificar, borrar o insertar una fila
 * directamente en MySQL rompe la cadena y la auditoría lo detecta.
 * El usuario JDBC solo tiene SELECT e INSERT sobre esta tabla.
 */
public final class BitacoraSeguridad {

    public static final String HASH_GENESIS = "0000000000000000000000000000000000000000000000000000000000000000";
    public static final String EXITO = "EXITO";
    public static final String RECHAZO = "RECHAZO";
    public static final String FALLO = "FALLO";
    public static final String ALERTA = "ALERTA";

    private static final DateTimeFormatter FORMATO_FECHA = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS");
    private static final String COLUMNAS = "SELECT id, fecha, id_usuario, usuario, accion, resultado, detalle, "
            + "ip_origen, hash_anterior, hash_actual FROM bitacora_seguridad ";
    /** Un solo servidor escribe la bitácora; el candado evita que dos hilos encadenen sobre el mismo hash. */
    private static final Object CANDADO = new Object();

    private final ConexionBD bd;

    public BitacoraSeguridad(ConexionBD bd) {
        this.bd = bd;
    }

    public void registrar(Long idUsuario, String usuario, String accion, String resultado, String detalle,
                          String ip) throws SQLException {
        String usuarioLimpio = limpiar(usuario, 30);
        String accionLimpia = limpiar(accion, 40);
        String resultadoLimpio = limpiar(resultado, 10);
        String detalleLimpio = limpiar(detalle, 500);
        String ipLimpia = limpiar(ip, 45);
        synchronized (CANDADO) {
            try (Connection conexion = bd.abrir()) {
                String anterior = ultimoHash(conexion);
                String fecha = LocalDateTime.now().format(FORMATO_FECHA);
                String actual = calcularHash(anterior, fecha, idUsuario, usuarioLimpio, accionLimpia,
                        resultadoLimpio, detalleLimpio, ipLimpia);
                try (PreparedStatement sentencia = conexion.prepareStatement(
                        "INSERT INTO bitacora_seguridad (fecha, id_usuario, usuario, accion, resultado, detalle, "
                                + "ip_origen, hash_anterior, hash_actual) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
                    sentencia.setString(1, fecha);
                    if (idUsuario == null) {
                        sentencia.setNull(2, java.sql.Types.INTEGER);
                    } else {
                        sentencia.setLong(2, idUsuario);
                    }
                    sentencia.setString(3, usuarioLimpio);
                    sentencia.setString(4, accionLimpia);
                    sentencia.setString(5, resultadoLimpio);
                    sentencia.setString(6, detalleLimpio);
                    sentencia.setString(7, ipLimpia);
                    sentencia.setString(8, anterior);
                    sentencia.setString(9, actual);
                    sentencia.executeUpdate();
                }
            }
        }
    }

    /** Para rutas de error: si la bitácora falla, se avisa en consola sin tumbar la conexión. */
    public void registrarSinFallar(Long idUsuario, String usuario, String accion, String resultado, String detalle,
                                   String ip) {
        try {
            registrar(idUsuario, usuario, accion, resultado, detalle, ip);
        } catch (SQLException | RuntimeException e) {
            System.err.println("No se pudo escribir en la bitácora: " + e.getClass().getSimpleName());
        }
    }

    public static String calcularHash(String anterior, String fecha, Long idUsuario, String usuario, String accion,
                                      String resultado, String detalle, String ip) {
        return Cripto.sha256Hex(anterior + "|" + fecha + "|" + (idUsuario == null ? "" : idUsuario.toString())
                + "|" + usuario + "|" + accion + "|" + resultado + "|" + detalle + "|" + ip);
    }

    public List<RegistroBitacora> listarUltimos(int limite) throws SQLException {
        List<RegistroBitacora> registros = new ArrayList<>();
        try (Connection conexion = bd.abrir();
             PreparedStatement consulta = conexion.prepareStatement(COLUMNAS + "ORDER BY id DESC LIMIT ?")) {
            consulta.setInt(1, limite);
            try (ResultSet fila = consulta.executeQuery()) {
                while (fila.next()) {
                    registros.add(leer(fila));
                }
            }
        }
        Collections.reverse(registros);
        return registros;
    }

    /** Auditoría criptográfica: recalcula toda la cadena y reporta el primer registro roto. */
    public ResultadoAuditoria verificarCadena() throws SQLException {
        try (Connection conexion = bd.abrir();
             PreparedStatement consulta = conexion.prepareStatement(COLUMNAS + "ORDER BY id");
             ResultSet fila = consulta.executeQuery()) {
            String anteriorEsperado = HASH_GENESIS;
            long revisados = 0;
            while (fila.next()) {
                RegistroBitacora registro = leer(fila);
                revisados++;
                if (!anteriorEsperado.equals(registro.hashAnterior())) {
                    return ResultadoAuditoria.rota(revisados, registro.id(),
                            "El hash_anterior no coincide con el registro previo: se borró, insertó o reordenó un registro");
                }
                String recalculado = calcularHash(registro.hashAnterior(), registro.fecha(), registro.idUsuario(),
                        registro.usuario(), registro.accion(), registro.resultado(), registro.detalle(),
                        registro.ipOrigen());
                if (!recalculado.equals(registro.hashActual())) {
                    return ResultadoAuditoria.rota(revisados, registro.id(),
                            "El contenido del registro fue modificado: el SHA-256 recalculado no coincide");
                }
                anteriorEsperado = registro.hashActual();
            }
            return ResultadoAuditoria.integra(revisados);
        }
    }

    private static String ultimoHash(Connection conexion) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT hash_actual FROM bitacora_seguridad ORDER BY id DESC LIMIT 1");
             ResultSet fila = consulta.executeQuery()) {
            return fila.next() ? fila.getString(1) : HASH_GENESIS;
        }
    }

    private static RegistroBitacora leer(ResultSet fila) throws SQLException {
        long idUsuario = fila.getLong("id_usuario");
        Long idUsuarioLeido = fila.wasNull() ? null : idUsuario;
        return new RegistroBitacora(fila.getLong("id"), fila.getString("fecha"), idUsuarioLeido,
                fila.getString("usuario"), fila.getString("accion"), fila.getString("resultado"),
                fila.getString("detalle"), fila.getString("ip_origen"), fila.getString("hash_anterior"),
                fila.getString("hash_actual"));
    }

    /** Quita '|' y caracteres de control (separadores de la cadena y de inyección en logs) y recorta. */
    static String limpiar(String valor, int maximo) {
        if (valor == null) {
            return "";
        }
        String limpio = valor.replaceAll("[|\\p{Cntrl}]", " ");
        return limpio.length() > maximo ? limpio.substring(0, maximo) : limpio;
    }
}
