package securevault.nucleo.correo;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Cliente SMTP mínimo sobre TLS implícito (puerto 465), sin bibliotecas externas.
 * Verifica el certificado y el nombre del servidor de correo y se autentica con AUTH LOGIN.
 */
public final class ClienteSmtp {

    private static final int TIEMPO_ESPERA_MILISEGUNDOS = 5000;
    private static final String VERIFICACION_NOMBRE_SERVIDOR = "HTTPS";
    private static final boolean CERRAR_SOCKET_BASE = true;
    private static final int CLASE_EXITO = 2;
    private static final int CLASE_CONTINUAR = 3;
    private static final int DIVISOR_CLASE = 100;
    private static final int LONGITUD_CODIGO = 3;
    private static final int INICIO_CODIGO = 0;
    private static final char SEPARADOR_FINAL = ' ';
    private static final String FIN_LINEA = "\r\n";
    private static final String PUNTO_FIN_DATOS = ".";
    private static final String FIN_DATOS = FIN_LINEA + PUNTO_FIN_DATOS + FIN_LINEA;
    private static final String COMANDO_SALUDO = "EHLO securevault";
    private static final String COMANDO_AUTENTICAR = "AUTH LOGIN";
    private static final String COMANDO_REMITENTE = "MAIL FROM:<%s>";
    private static final String COMANDO_DESTINATARIO = "RCPT TO:<%s>";
    private static final String COMANDO_DATOS = "DATA";
    private static final String COMANDO_SALIR = "QUIT";
    private static final String RESPUESTA_INESPERADA = "El servidor de correo respondió %s a %s";
    private static final String CONEXION_CERRADA = "El servidor de correo cerró la conexión";
    private static final String PASO_CONTRASENA = "la contraseña de aplicación";

    private final String host;
    private final int puerto;
    private final String remitente;
    private final String contrasena;

    public ClienteSmtp(String host, int puerto, String remitente, String contrasena) {
        this.host = host;
        this.puerto = puerto;
        this.remitente = remitente;
        this.contrasena = contrasena;
    }

    public String getRemitente() {
        return remitente;
    }

    public void enviar(String destinatario, String mensajeMime) throws IOException {
        Socket socketBase = new Socket();
        socketBase.connect(new InetSocketAddress(host, puerto), TIEMPO_ESPERA_MILISEGUNDOS);
        SSLSocketFactory fabrica = (SSLSocketFactory) SSLSocketFactory.getDefault();
        try (SSLSocket socket = (SSLSocket) fabrica.createSocket(socketBase, host, puerto, CERRAR_SOCKET_BASE)) {
            SSLParameters parametros = socket.getSSLParameters();
            parametros.setEndpointIdentificationAlgorithm(VERIFICACION_NOMBRE_SERVIDOR);
            socket.setSSLParameters(parametros);
            socket.setSoTimeout(TIEMPO_ESPERA_MILISEGUNDOS);
            socket.startHandshake();
            BufferedReader lector = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            Conversacion conversacion = new Conversacion(lector, socket.getOutputStream());
            conversar(conversacion, destinatario, mensajeMime);
        } finally {
            socketBase.close();
        }
    }

    private void conversar(Conversacion conversacion, String destinatario, String mensajeMime) throws IOException {
        conversacion.esperar(CLASE_EXITO, host);
        conversacion.enviar(COMANDO_SALUDO, CLASE_EXITO);
        conversacion.enviar(COMANDO_AUTENTICAR, CLASE_CONTINUAR);
        conversacion.enviar(aBase64(remitente), CLASE_CONTINUAR);
        conversacion.enviarSecreto(aBase64(contrasena), CLASE_EXITO);
        conversacion.enviar(String.format(COMANDO_REMITENTE, remitente), CLASE_EXITO);
        conversacion.enviar(String.format(COMANDO_DESTINATARIO, destinatario), CLASE_EXITO);
        conversacion.enviar(COMANDO_DATOS, CLASE_CONTINUAR);
        conversacion.escribir(mensajeMime + FIN_DATOS);
        conversacion.esperar(CLASE_EXITO, COMANDO_DATOS);
        conversacion.enviar(COMANDO_SALIR, CLASE_EXITO);
    }

    private static String aBase64(String texto) {
        return Base64.getEncoder().encodeToString(texto.getBytes(StandardCharsets.UTF_8));
    }

    private static final class Conversacion {

        private final BufferedReader lector;
        private final OutputStream salida;

        private Conversacion(BufferedReader lector, OutputStream salida) {
            this.lector = lector;
            this.salida = salida;
        }

        private void enviar(String comando, int claseEsperada) throws IOException {
            escribir(comando + FIN_LINEA);
            esperar(claseEsperada, comando);
        }

        private void enviarSecreto(String comando, int claseEsperada) throws IOException {
            escribir(comando + FIN_LINEA);
            esperar(claseEsperada, PASO_CONTRASENA);
        }

        private void escribir(String texto) throws IOException {
            salida.write(texto.getBytes(StandardCharsets.UTF_8));
            salida.flush();
        }

        private void esperar(int claseEsperada, String paso) throws IOException {
            String linea = leerLinea();
            while (linea.length() > LONGITUD_CODIGO && linea.charAt(LONGITUD_CODIGO) != SEPARADOR_FINAL) {
                linea = leerLinea();
            }
            String codigo = linea.substring(INICIO_CODIGO, Math.min(LONGITUD_CODIGO, linea.length()));
            boolean esNumerico = codigo.length() == LONGITUD_CODIGO && codigo.chars().allMatch(Character::isDigit);
            boolean esEsperado = esNumerico && Integer.parseInt(codigo) / DIVISOR_CLASE == claseEsperada;
            if (!esEsperado) {
                throw new IOException(String.format(RESPUESTA_INESPERADA, linea, paso));
            }
        }

        private String leerLinea() throws IOException {
            String linea = lector.readLine();
            if (linea == null) {
                throw new IOException(CONEXION_CERRADA);
            }
            return linea;
        }
    }
}
