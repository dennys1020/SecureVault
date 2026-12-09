package securevault.consola.herramientas;

import securevault.comun.AccionPermitida;
import securevault.comun.CanalCliente;
import securevault.comun.Mensaje;
import securevault.comun.TransporteTramas;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;

/**
 * Genera la evidencia de los controles del proxy contra denegación de servicio. Usa las mismas variables que
 * ClienteDePruebaProxy (SV_CA_CERTIFICADO y, opcionales, SV_PROXY_DIRECCION y SV_PROXY_PUERTO).
 *
 *   peticiones  30 peticiones seguidas por una conexión: el rate limiting corta la conexión tras la ráfaga
 *   conexiones  20 conexiones simultáneas desde la misma IP: solo se aceptan las permitidas
 *   lenta       una trama enviada byte por byte cada segundo (Slowloris): el proxy la corta a los 10 s
 *
 *   java -cp out securevault.consola.herramientas.PruebaDenegacionServicio peticiones
 */
public final class PruebaDenegacionServicio {

    private static final String PRUEBA_PETICIONES = "peticiones";
    private static final String PRUEBA_CONEXIONES = "conexiones";
    private static final String PRUEBA_LENTA = "lenta";
    private static final String USO = "Uso: PruebaDenegacionServicio peticiones | conexiones | lenta";
    private static final String SIN_PRUEBA = "-";
    private static final int INDICE_PRUEBA = 0;
    private static final int PETICIONES_DE_LA_INUNDACION = 30;
    private static final int CONEXIONES_DE_LA_INUNDACION = 20;
    private static final int ESPERA_DEL_SALUDO_MS = 2 * 1000;
    private static final int SEGUNDOS_MAXIMOS_TRAMA_LENTA = 30;
    private static final int UN_SEGUNDO_MS = 1000;
    private static final int FIN_DE_FLUJO = -1;
    private static final int BYTE_DE_RELLENO = 'A';
    private static final int UNA = 1;
    private static final int NINGUNA = 0;
    private static final String CAMPO_TOKEN = "token";
    private static final String TOKEN_FALSO = "token-de-prueba";
    private static final String RESULTADO_PETICIONES = "Peticiones enviadas: %d | respondidas: %d | %s%n";
    private static final String CONEXION_CORTADA = "el proxy cortó la conexión";
    private static final String CONEXION_SIGUIO_ABIERTA = "FALLA: la conexión nunca se cortó";
    private static final String RESULTADO_CONEXIONES = "Conexiones intentadas: %d | aceptadas: %d | rechazadas: %d%n";
    private static final String RESULTADO_LENTA = "Bytes enviados: %d en %d s | %s%n";

    private PruebaDenegacionServicio() {
    }

    public static void main(String[] argumentos) throws IOException {
        String prueba = argumentos.length > INDICE_PRUEBA ? argumentos[INDICE_PRUEBA] : SIN_PRUEBA;
        if (PRUEBA_PETICIONES.equals(prueba)) {
            inundarConPeticiones();
        } else if (PRUEBA_CONEXIONES.equals(prueba)) {
            abrirConexionesSimultaneas();
        } else if (PRUEBA_LENTA.equals(prueba)) {
            enviarTramaLenta();
        } else {
            System.out.println(USO);
        }
    }

    private static void inundarConPeticiones() throws IOException {
        int respondidas = 0;
        boolean abierta = true;
        try (ClienteDePruebaProxy cliente = ClienteDePruebaProxy.conectar()) {
            for (int enviada = 0; enviada < PETICIONES_DE_LA_INUNDACION && abierta; enviada++) {
                abierta = enviarSinFallar(cliente);
                respondidas += abierta ? UNA : NINGUNA;
            }
        }
        System.out.printf(RESULTADO_PETICIONES, respondidas + (abierta ? NINGUNA : UNA), respondidas,
                abierta ? CONEXION_SIGUIO_ABIERTA : CONEXION_CORTADA);
    }

    private static void abrirConexionesSimultaneas() throws IOException {
        List<Socket> sockets = new ArrayList<>();
        int aceptadas = 0;
        try {
            for (int intento = 0; intento < CONEXIONES_DE_LA_INUNDACION; intento++) {
                Socket socket = ClienteDePruebaProxy.abrirSocket();
                sockets.add(socket);
                aceptadas += recibeSaludo(socket) ? UNA : NINGUNA;
            }
        } finally {
            for (Socket socket : sockets) {
                socket.close();
            }
        }
        System.out.printf(RESULTADO_CONEXIONES, CONEXIONES_DE_LA_INUNDACION, aceptadas,
                CONEXIONES_DE_LA_INUNDACION - aceptadas);
    }

    private static void enviarTramaLenta() throws IOException {
        int segundos = 0;
        boolean abierta = true;
        try (Socket socket = ClienteDePruebaProxy.abrirSocket()) {
            InputStream entrada = socket.getInputStream();
            OutputStream salida = socket.getOutputStream();
            TransporteTramas.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA);
            socket.setSoTimeout(UN_SEGUNDO_MS);
            while (abierta && segundos < SEGUNDOS_MAXIMOS_TRAMA_LENTA) {
                abierta = enviarUnByte(salida) && sigueAbierta(entrada);
                segundos++;
            }
        }
        System.out.printf(RESULTADO_LENTA, segundos, segundos, abierta ? CONEXION_SIGUIO_ABIERTA : CONEXION_CORTADA);
    }

    /** Envía un LOGOUT con un token falso; devuelve false si el proxy ya cerró la conexión. */
    private static boolean enviarSinFallar(ClienteDePruebaProxy cliente) {
        boolean respondida = true;
        try {
            Mensaje peticion = ClienteDePruebaProxy.peticion(AccionPermitida.LOGOUT).poner(CAMPO_TOKEN, TOKEN_FALSO);
            cliente.enviar(peticion);
        } catch (IOException e) {
            respondida = false;
        }
        return respondida;
    }

    private static boolean recibeSaludo(Socket socket) throws IOException {
        boolean recibido = true;
        socket.setSoTimeout(ESPERA_DEL_SALUDO_MS);
        try {
            TransporteTramas.leer(socket.getInputStream(), CanalCliente.TAMANO_MAXIMO_TRAMA);
        } catch (IOException e) {
            recibido = false;
        }
        return recibido;
    }

    private static boolean enviarUnByte(OutputStream salida) {
        boolean enviado = true;
        try {
            salida.write(BYTE_DE_RELLENO);
            salida.flush();
        } catch (IOException e) {
            enviado = false;
        }
        return enviado;
    }

    /** Espera un segundo: si el proxy cerró la conexión, read devuelve fin de flujo o falla. */
    private static boolean sigueAbierta(InputStream entrada) {
        boolean abierta;
        try {
            abierta = entrada.read() != FIN_DE_FLUJO;
        } catch (SocketTimeoutException e) {
            abierta = true;
        } catch (IOException e) {
            abierta = false;
        }
        return abierta;
    }
}
