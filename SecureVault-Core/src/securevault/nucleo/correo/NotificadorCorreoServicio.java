package securevault.nucleo.correo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import securevault.comun.ValidacionExcepcion;
import securevault.nucleo.dominio.PropositoCodigo;
import securevault.nucleo.seguridad.CodigoVerificacionServicio;

/**
 * Envía los códigos de verificación por correo. Espera el envío unos segundos para poder avisar si falla,
 * sin pasarse del tiempo que el proxy espera la respuesta; si tarda más, el envío sigue en segundo plano.
 */
public final class NotificadorCorreoServicio {

    private static final Logger REGISTRADOR = Logger.getLogger(NotificadorCorreoServicio.class.getName());
    private static final long ESPERA_ENVIO_MILISEGUNDOS = 6000;
    private static final Pattern FORMATO_CORREO = Pattern.compile("^[^\\s<>@\"]+@[^\\s<>@\"]+\\.[^\\s<>@\"]+$");
    private static final String NOMBRE_HILO = "securevault-correo";
    private static final String NOMBRE_REMITENTE = "SecureVault";
    private static final String FIN_LINEA = "\r\n";
    private static final String FORMATO_FECHA = "EEE, dd MMM yyyy HH:mm:ss Z";
    private static final String CABECERAS = "From: " + NOMBRE_REMITENTE + " <%s>" + FIN_LINEA
            + "To: <%s>" + FIN_LINEA
            + "Subject: =?UTF-8?B?%s?=" + FIN_LINEA
            + "Date: %s" + FIN_LINEA
            + "MIME-Version: 1.0" + FIN_LINEA
            + "Content-Type: text/plain; charset=UTF-8" + FIN_LINEA
            + "Content-Transfer-Encoding: base64" + FIN_LINEA + FIN_LINEA;
    private static final String CUERPO = "%s%n%nCódigo: %s%n%nVence en %d minutos y solo se puede usar una vez.%n"
            + "Si no lo solicitaste, ignora este mensaje y avisa al oficial de seguridad.%n"
            + "SecureVault nunca te pedirá este código por teléfono ni por otro medio.";
    private static final String MASCARA = "***";
    private static final char ARROBA = '@';
    private static final int PRIMER_CARACTER = 0;
    private static final int UN_CARACTER = 1;
    private static final String CORREO_INVALIDO = "El usuario no tiene un correo válido registrado.";
    private static final String ENVIO_FALLIDO = "No se pudo enviar el código por correo. Intenta de nuevo.";
    private static final String ENVIO_INTERRUMPIDO = "Se interrumpió el envío del código.";
    private static final String CORREO_ENVIADO = "CORREO | ENVIADO {0}";
    private static final String CORREO_EN_CURSO = "CORREO | ENVIO_EN_CURSO {0}";
    private static final String CORREO_FALLIDO = "CORREO | FALLO {0}";

    private final ClienteSmtp clienteSmtp;
    private final ExecutorService hiloEnvio = Executors.newSingleThreadExecutor(tarea -> {
        Thread hilo = new Thread(tarea, NOMBRE_HILO);
        hilo.setDaemon(true);
        return hilo;
    });

    public NotificadorCorreoServicio(ClienteSmtp clienteSmtp) {
        this.clienteSmtp = clienteSmtp;
    }

    public void enviarCodigo(String destinatario, char[] codigo, PropositoCodigo proposito) {
        if (destinatario == null || !FORMATO_CORREO.matcher(destinatario).matches()) {
            throw new ValidacionExcepcion(CORREO_INVALIDO);
        }
        String mensajeMime = construirMensaje(destinatario, new String(codigo), proposito);
        String correoEnmascarado = enmascarar(destinatario);
        Future<?> envio = hiloEnvio.submit(() -> {
            try {
                clienteSmtp.enviar(destinatario, mensajeMime);
                REGISTRADOR.log(Level.INFO, CORREO_ENVIADO, correoEnmascarado);
            } catch (IOException | RuntimeException e) {
                REGISTRADOR.log(Level.WARNING, CORREO_FALLIDO, e.getMessage());
                throw e;
            }
            return null;
        });
        esperarEnvio(envio, correoEnmascarado);
    }

    public static String enmascarar(String correo) {
        int posicionArroba = correo.indexOf(ARROBA);
        String usuario = correo.substring(PRIMER_CARACTER, Math.max(posicionArroba, PRIMER_CARACTER));
        String primerCaracter = usuario.isEmpty() ? MASCARA : usuario.substring(PRIMER_CARACTER, UN_CARACTER);
        String ultimoCaracter = usuario.length() > UN_CARACTER ? usuario.substring(usuario.length() - UN_CARACTER)
                : MASCARA;
        return primerCaracter + MASCARA + ultimoCaracter + correo.substring(Math.max(posicionArroba,
                PRIMER_CARACTER));
    }

    private static void esperarEnvio(Future<?> envio, String correoEnmascarado) {
        try {
            envio.get(ESPERA_ENVIO_MILISEGUNDOS, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            REGISTRADOR.log(Level.INFO, CORREO_EN_CURSO, correoEnmascarado);
        } catch (ExecutionException e) {
            throw new ValidacionExcepcion(ENVIO_FALLIDO);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ValidacionExcepcion(ENVIO_INTERRUMPIDO);
        }
    }

    private String construirMensaje(String destinatario, String codigo, PropositoCodigo proposito) {
        String asunto = Base64.getEncoder().encodeToString(proposito.getAsunto().getBytes(StandardCharsets.UTF_8));
        String fecha = new SimpleDateFormat(FORMATO_FECHA, Locale.US).format(new Date());
        String cuerpo = String.format(Locale.ROOT, CUERPO, proposito.getExplicacion(), codigo,
                CodigoVerificacionServicio.MINUTOS_VIGENCIA);
        String cuerpoBase64 = Base64.getMimeEncoder().encodeToString(cuerpo.getBytes(StandardCharsets.UTF_8));
        return String.format(CABECERAS, clienteSmtp.getRemitente(), destinatario, asunto, fecha) + cuerpoBase64;
    }
}
