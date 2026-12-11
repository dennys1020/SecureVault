package securevault.nucleo.herramientas;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.comun.RegistroOperacionesComun;
import securevault.nucleo.dominio.RegistroBitacora;
import securevault.nucleo.repositorio.BitacoraSeguridadRepositorio;
import securevault.nucleo.seguridad.HashSecreto;

public final class GeneradorSemilla {

    private static final Logger REGISTRADOR = Logger.getLogger(GeneradorSemilla.class.getName());
    private static final String[][] USUARIOS_DEMO = {
        {"1", "operador1", "Ana Torres (Operadora)", "1", "cbsam575@gmail.com"},
        {"2", "operador2", "Luis Méndez (Operador)", "1", "sam10huv@gmail.com"},
        {"3", "autorizador1", "Marta Ruiz (Autorizadora)", "2", "dom990939@gmail.com"},
        {"4", "autorizador2", "Jorge Salas (Autorizador)", "2", "menbridget0@gmail.com"},
        {"5", "auditor1", "Sofía Herrera (Auditora)", "3", "bridgetmen16@gmail.com"},
    };
    private static final String CONTRASENA_DEMO = "SecureVault#2026";
    private static final String ARCHIVO_SALIDA_PREDETERMINADO = "semilla-generada.sql";
    private static final int INDICE_ARCHIVO_SALIDA = 0;
    private static final int INDICE_ID = 0;
    private static final int INDICE_USUARIO = 1;
    private static final int INDICE_NOMBRE_COMPLETO = 2;
    private static final int INDICE_ROL = 3;
    private static final int INDICE_CORREO = 4;
    private static final String FECHA_GENESIS = "2026-12-05 00:00:00.000";
    private static final String ACCION_GENESIS = "INICIO_BITACORA";
    private static final String DETALLE_GENESIS = "Registro génesis de la cadena SHA-256";
    private static final String IP_GENESIS = "127.0.0.1";
    private static final String INSERTAR_USUARIOS_CONSULTA =
            "INSERT INTO usuarios (id, nombre_usuario, nombre_completo, "
            + "id_rol, correo, hash_contrasena) VALUES";
    private static final String FORMATO_FILA_USUARIO = "  (%s, '%s', '%s', %s, '%s',%n   '%s')%s%n";
    private static final String INSERTAR_BITACORA_CONSULTA =
            "INSERT INTO bitacora_seguridad (fecha, id_usuario, usuario, "
            + "accion, resultado, detalle, ip_origen, hash_anterior, hash_actual) VALUES";
    private static final String FORMATO_FILA_BITACORA =
            "  ('%s', NULL, '%s', '%s', '%s', '%s', '%s',%n   '%s',%n   '%s');%n";
    private static final String SEPARADOR_FILAS = ",";
    private static final String FIN_ULTIMA_FILA = ";";
    private static final String SEMILLA_ESCRITA = "Semilla escrita en {0}";

    private GeneradorSemilla() {
    }

    public static void main(String[] argumentos) throws IOException {
        RegistroOperacionesComun.habilitarSalidaConsola();
        boolean tieneArchivoSalida = argumentos.length > INDICE_ARCHIVO_SALIDA;
        String rutaSalida = tieneArchivoSalida ? argumentos[INDICE_ARCHIVO_SALIDA] : ARCHIVO_SALIDA_PREDETERMINADO;
        Path archivoSalida = Paths.get(rutaSalida);
        StringBuilder sql = new StringBuilder();
        agregarUsuarios(sql);
        sql.append(System.lineSeparator());
        agregarRegistroGenesis(sql);
        Files.write(archivoSalida, sql.toString().getBytes(StandardCharsets.UTF_8));
        REGISTRADOR.log(Level.INFO, SEMILLA_ESCRITA, archivoSalida.toAbsolutePath());
    }

    private static void agregarUsuarios(StringBuilder sql) {
        sql.append(INSERTAR_USUARIOS_CONSULTA).append(System.lineSeparator());
        for (int i = 0; i < USUARIOS_DEMO.length; i++) {
            String[] usuario = USUARIOS_DEMO[i];
            String finFila = i < USUARIOS_DEMO.length - 1 ? SEPARADOR_FILAS : FIN_ULTIMA_FILA;
            sql.append(String.format(FORMATO_FILA_USUARIO, usuario[INDICE_ID], usuario[INDICE_USUARIO],
                    usuario[INDICE_NOMBRE_COMPLETO], usuario[INDICE_ROL], usuario[INDICE_CORREO],
                    HashSecreto.hash(CONTRASENA_DEMO.toCharArray()), finFila));
        }
    }

    private static void agregarRegistroGenesis(StringBuilder sql) {
        RegistroBitacora registro = RegistroBitacora.paraAnonimo(ACCION_GENESIS, DETALLE_GENESIS, IP_GENESIS);
        registro.setNombreUsuario(RegistroBitacora.USUARIO_SISTEMA);
        registro.setResultado(RegistroBitacora.RESULTADO_EXITO);
        registro.setFecha(FECHA_GENESIS);
        registro.setHashAnterior(BitacoraSeguridadRepositorio.HASH_GENESIS);
        String hash = BitacoraSeguridadRepositorio.calcularHash(registro);
        sql.append(INSERTAR_BITACORA_CONSULTA).append(System.lineSeparator());
        sql.append(String.format(FORMATO_FILA_BITACORA, FECHA_GENESIS, registro.getNombreUsuario(),
                registro.getAccion(), registro.getResultado(), registro.getDetalle(), registro.getIpOrigen(),
                registro.getHashAnterior(), hash));
    }
}
