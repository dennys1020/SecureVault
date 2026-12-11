package securevault.comun;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.Locale;
import java.util.logging.ConsoleHandler;
import java.util.logging.FileHandler;
import java.util.logging.Formatter;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

public final class RegistroOperacionesComun {

    private static final String NOMBRE_REGISTRADOR_RAIZ = "securevault";
    private static final Logger REGISTRADOR_RAIZ = Logger.getLogger(NOMBRE_REGISTRADOR_RAIZ);
    private static final int BYTES_MAXIMOS_ARCHIVO = 1024 * 1024;
    private static final int ARCHIVOS_MAXIMOS = 5;
    private static final String VARIABLE_DIRECTORIO_LOG = "SV_LOG_DIR";
    private static final String DIRECTORIO_LOG_PREDETERMINADO = "logs";
    private static final String SUFIJO_PATRON_ARCHIVO = "-%g.log";
    private static final String PORCENTAJE_ESCAPADO = "%%";
    private static final String PORCENTAJE = "%";
    private static final String CODIFICACION = "UTF-8";
    private static final String SEPARADOR_CAMPOS = " | ";
    private static final char RETORNO_CARRO = '\r';
    private static final char SALTO_LINEA = '\n';
    private static final char ESPACIO = ' ';
    private static final String RESULTADO_EXITO = "EXITO";
    private static final String RESULTADO_ERROR = "ERROR";
    private static final String RESULTADO_RESPUESTA_INVALIDA = "RESPUESTA_INVALIDA";
    private static final String RESULTADO_CADENA_ROTA = "CADENA_ALTERADA";
    private static final String VACIO = "";
    private static final String FORMATO_RESULTADO_ACCION = "{0} | {1}";
    private static final String FORMATO_ACCION_FALLIDA = "{0} | FALLO";
    private static final String LOG_NO_ABIERTO = "No se pudo abrir el registro de {0}";

    static {
        REGISTRADOR_RAIZ.setUseParentHandlers(false);
    }

    private RegistroOperacionesComun() {
    }

    public static synchronized void iniciar(String componente) {
        if (REGISTRADOR_RAIZ.getHandlers().length == 0) {
            try {
                REGISTRADOR_RAIZ.addHandler(crearManejadorArchivo(componente));
            } catch (IOException | IllegalArgumentException | SecurityException e) {
                habilitarSalidaConsola();
                REGISTRADOR_RAIZ.log(Level.WARNING, LOG_NO_ABIERTO, componente);
            }
        }
    }

    public static synchronized void habilitarSalidaConsola() {
        boolean tieneManejadorConsola = false;
        for (Handler manejador : REGISTRADOR_RAIZ.getHandlers()) {
            tieneManejadorConsola = tieneManejadorConsola || manejador instanceof ConsoleHandler;
        }
        if (!tieneManejadorConsola) {
            ConsoleHandler manejadorConsola = new ConsoleHandler();
            manejadorConsola.setFormatter(new FormateadorSaneado());
            REGISTRADOR_RAIZ.addHandler(manejadorConsola);
        }
    }

    public static void registrarRespuesta(Logger registrador, AccionPermitida accion, Mensaje respuesta) {
        String estado = respuesta.getTextoOPredeterminado(CampoMensaje.ESTADO, VACIO);
        String resultado = getResultadoExito(accion, respuesta);
        Level nivel = Level.INFO;
        if (!Mensaje.ESTADO_CORRECTO.equals(estado)) {
            resultado = Mensaje.ESTADO_ERROR.equals(estado) ? RESULTADO_ERROR : RESULTADO_RESPUESTA_INVALIDA;
            nivel = Level.WARNING;
        } else if (RESULTADO_CADENA_ROTA.equals(resultado)) {
            nivel = Level.WARNING;
        }
        registrador.log(nivel, FORMATO_RESULTADO_ACCION, new Object[] {accion.getCodigo(), resultado});
    }

    public static void registrarFallo(Logger registrador, String accion, Throwable causa) {
        LogRecord registroLog = new LogRecord(Level.SEVERE, FORMATO_ACCION_FALLIDA);
        registroLog.setLoggerName(registrador.getName());
        registroLog.setParameters(new Object[] {accion});
        registroLog.setThrown(causa);
        registrador.log(registroLog);
    }

    private static String getResultadoExito(AccionPermitida accion, Mensaje respuesta) {
        String resultado = RESULTADO_EXITO;
        if (accion == AccionPermitida.DECIDIR_ORDEN) {
            String estadoOrden = respuesta.getTextoOPredeterminado(CampoMensaje.ESTADO_ORDEN, VACIO);
            boolean esAprobada = Decision.APROBADA.getCodigo().equals(estadoOrden);
            if (esAprobada || Decision.RECHAZADA.getCodigo().equals(estadoOrden)) {
                resultado = estadoOrden;
            }
        } else if (accion == AccionPermitida.AUDITAR_BITACORA) {
            if (CampoMensaje.NO.equals(respuesta.getTextoOPredeterminado(CampoMensaje.ES_INTEGRA, VACIO))) {
                resultado = RESULTADO_CADENA_ROTA;
            }
        }
        return resultado;
    }

    private static FileHandler crearManejadorArchivo(String componente) throws IOException {
        String rutaDirectorio = VariablesEntornoComun.getOpcional(VARIABLE_DIRECTORIO_LOG,
                DIRECTORIO_LOG_PREDETERMINADO);
        Path directorio = Paths.get(rutaDirectorio).toAbsolutePath();
        Files.createDirectories(directorio);
        String rutaArchivo = directorio.resolve(componente.toLowerCase(Locale.ROOT)).toString();
        String patronArchivo = rutaArchivo.replace(PORCENTAJE, PORCENTAJE_ESCAPADO) + SUFIJO_PATRON_ARCHIVO;
        FileHandler manejadorArchivo = new FileHandler(patronArchivo, BYTES_MAXIMOS_ARCHIVO, ARCHIVOS_MAXIMOS, true);
        manejadorArchivo.setEncoding(CODIFICACION);
        manejadorArchivo.setFormatter(new FormateadorSaneado());
        return manejadorArchivo;
    }

    private static final class FormateadorSaneado extends Formatter {

        @Override
        public String format(LogRecord registroLog) {
            String mensaje = formatMessage(registroLog);
            if (registroLog.getThrown() != null) {
                mensaje = mensaje + SEPARADOR_CAMPOS + registroLog.getThrown().getClass().getSimpleName();
            }
            String mensajeSaneado = mensaje.replace(RETORNO_CARRO, ESPACIO).replace(SALTO_LINEA, ESPACIO);
            return Instant.ofEpochMilli(registroLog.getMillis()) + SEPARADOR_CAMPOS
                    + registroLog.getLevel().getName() + SEPARADOR_CAMPOS
                    + mensajeSaneado + System.lineSeparator();
        }
    }
}
