package securevault.comun;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.Locale;
import java.util.logging.FileHandler;
import java.util.logging.Formatter;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

public final class RegistroOperaciones {
    private static final int LIMITE_BYTES = 1024 * 1024;
    private static final int ARCHIVOS_MAXIMOS = 5;
    private static final Logger REGISTRO = Logger.getLogger("securevault");

    static {
        REGISTRO.setUseParentHandlers(false);
    }

    private RegistroOperaciones() {
    }

    public static synchronized void iniciar(String componente) {
        if (REGISTRO.getHandlers().length != 0) {
            return;
        }
        try {
            Path carpeta = Paths.get(VariablesEntorno.opcional(
                    "SV_LOG_DIR", "logs")).toAbsolutePath();
            Files.createDirectories(carpeta);
            String ruta = carpeta.resolve(
                    componente.toLowerCase(Locale.ROOT)).toString();
            String patron = ruta.replace("%", "%%") + "-%g.log";
            FileHandler archivo = new FileHandler(
                    patron, LIMITE_BYTES, ARCHIVOS_MAXIMOS, true);
            archivo.setEncoding("UTF-8");
            archivo.setFormatter(new Formatter() {
                @Override
                public String format(LogRecord entrada) {
                    return Instant.ofEpochMilli(entrada.getMillis()) + " | "
                            + entrada.getLevel().getName() + " | "
                            + formatMessage(entrada) + System.lineSeparator();
                }
            });
            REGISTRO.addHandler(archivo);
        } catch (IOException | IllegalArgumentException | SecurityException e) {
            System.err.println("No se pudo abrir el registro de " + componente
                    + ": " + e.getClass().getSimpleName());
        }
    }

    public static void evento(String accion, String resultado) {
        escribir(Level.INFO, accion, resultado);
    }

    public static void aviso(String accion, String resultado) {
        escribir(Level.WARNING, accion, resultado);
    }

    public static void error(String accion, Throwable causa) {
        aviso(accion, "FALLO " + causa.getClass().getSimpleName());
    }

    public static void respuesta(AccionPermitida accion, Mensaje respuesta) {
        String nombre = accion.name();
        String estado = respuesta.textoOpcional(Mensaje.CAMPO_ESTADO, "");
        if (!Mensaje.ESTADO_OK.equals(estado)) {
            aviso(nombre, Mensaje.ESTADO_ERROR.equals(estado)
                    ? "ERROR" : "RESPUESTA_INVALIDA");
            return;
        }

        String resultado = "EXITO";
        if (accion == AccionPermitida.DECIDIR_ORDEN) {
            String decision = respuesta.textoOpcional("estadoOrden", "");
            if (Decision.APROBADA.name().equals(decision)
                    || Decision.RECHAZADA.name().equals(decision)) {
                resultado = decision;
            }
        } else if (accion == AccionPermitida.AUDITAR_BITACORA
                && "NO".equals(respuesta.textoOpcional("integra", ""))) {
            aviso(nombre, "CADENA_ALTERADA");
            return;
        }
        evento(nombre, resultado);
    }

    private static void escribir(Level nivel, String accion, String resultado) {
        String mensaje = accion + " | " + resultado;
        REGISTRO.log(nivel, mensaje.replace('\r', ' ').replace('\n', ' '));
    }
}
