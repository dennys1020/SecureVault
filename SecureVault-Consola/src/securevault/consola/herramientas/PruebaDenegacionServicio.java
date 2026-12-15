package securevault.consola.herramientas;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.net.ssl.SSLSocket;

import securevault.comun.AccionPermitida;
import securevault.comun.CampoMensaje;
import securevault.comun.CanalTlsComun;
import securevault.comun.Mensaje;
import securevault.comun.RegistroOperacionesComun;
import securevault.comun.ViolacionSeguridadExcepcion;

public final class PruebaDenegacionServicio {

    private static final Logger REGISTRADOR = Logger.getLogger(PruebaDenegacionServicio.class.getName());
    private static final String PRUEBA_PETICIONES = "peticiones";
    private static final String PRUEBA_CONEXIONES = "conexiones";
    private static final String PRUEBA_TRAMA_LENTA = "lenta";
    private static final String USO = "Uso: DenialOfServiceSimulator peticiones | conexiones | lenta";
    private static final String SIN_PRUEBA = "-";
    private static final int INDICE_PRUEBA = 0;
    private static final int CANTIDAD_PETICIONES_INUNDACION = 30;
    private static final int CANTIDAD_CONEXIONES_INUNDACION = 20;
    private static final int TIEMPO_NEGOCIACION_MILISEGUNDOS = 2 * 1000;
    private static final int SEGUNDOS_MAXIMOS_TRAMA_LENTA = 30;
    private static final int UN_SEGUNDO_MILISEGUNDOS = 1000;
    private static final int FIN_DE_FLUJO = -1;
    private static final int BYTE_RELLENO = 'A';
    private static final String TOKEN_FALSO = "token-de-prueba";
    private static final String RESULTADO_PETICIONES = "Peticiones enviadas: {0} | respondidas: {1} | {2}";
    private static final String CONEXION_CORTADA = "el proxy cortó la conexión";
    private static final String CONEXION_SIGUIO_ABIERTA = "FALLA: la conexión nunca se cortó";
    private static final String RESULTADO_CONEXIONES = "Conexiones intentadas: {0} | aceptadas: {1} | rechazadas: {2}";
    private static final String RESULTADO_TRAMA_LENTA = "Bytes enviados: {0} en {0} s | {1}";

    private PruebaDenegacionServicio() {
    }

    public static void main(String[] argumentos) throws IOException {
        RegistroOperacionesComun.habilitarSalidaConsola();
        String nombrePrueba = argumentos.length > INDICE_PRUEBA ? argumentos[INDICE_PRUEBA] : SIN_PRUEBA;
        if (PRUEBA_PETICIONES.equals(nombrePrueba)) {
            inundarConPeticiones();
        } else if (PRUEBA_CONEXIONES.equals(nombrePrueba)) {
            abrirConexionesSimultaneas();
        } else if (PRUEBA_TRAMA_LENTA.equals(nombrePrueba)) {
            enviarTramaLenta();
        } else {
            REGISTRADOR.log(Level.INFO, USO);
        }
    }

    private static void inundarConPeticiones() throws IOException {
        int cantidadEnviadas = 0;
        int cantidadRespondidas = 0;
        boolean estaAbierto = true;
        try (ClienteDePruebaProxy cliente = ClienteDePruebaProxy.conectar()) {
            while (cantidadEnviadas < CANTIDAD_PETICIONES_INUNDACION && estaAbierto) {
                estaAbierto = enviarSinFallar(cliente);
                cantidadEnviadas++;
                if (estaAbierto) {
                    cantidadRespondidas++;
                }
            }
        }
        String resultadoFinal = estaAbierto ? CONEXION_SIGUIO_ABIERTA : CONEXION_CORTADA;
        REGISTRADOR.log(Level.INFO, RESULTADO_PETICIONES,
                new Object[] {cantidadEnviadas, cantidadRespondidas, resultadoFinal});
    }

    private static void abrirConexionesSimultaneas() throws IOException {
        X509Certificate certificadoCa = ClienteDePruebaProxy.leerCertificadoCa();
        List<Socket> sockets = new ArrayList<>();
        int cantidadAceptadas = 0;
        try {
            for (int intento = 0; intento < CANTIDAD_CONEXIONES_INUNDACION; intento++) {
                SSLSocket socket = ClienteDePruebaProxy.abrirSocketTls(certificadoCa);
                sockets.add(socket);
                if (completaNegociacion(socket, certificadoCa)) {
                    cantidadAceptadas++;
                }
            }
        } finally {
            for (Socket socket : sockets) {
                socket.close();
            }
        }
        int cantidadRechazadas = CANTIDAD_CONEXIONES_INUNDACION - cantidadAceptadas;
        REGISTRADOR.log(Level.INFO, RESULTADO_CONEXIONES,
                new Object[] {CANTIDAD_CONEXIONES_INUNDACION, cantidadAceptadas, cantidadRechazadas});
    }

    private static void enviarTramaLenta() throws IOException {
        int segundosTranscurridos = 0;
        boolean estaAbierto = true;
        X509Certificate certificadoCa = ClienteDePruebaProxy.leerCertificadoCa();
        try (SSLSocket socket = ClienteDePruebaProxy.abrirSocketTls(certificadoCa)) {
            CanalTlsComun.negociarConProxy(socket, certificadoCa);
            InputStream entrada = socket.getInputStream();
            OutputStream salida = socket.getOutputStream();
            socket.setSoTimeout(UN_SEGUNDO_MILISEGUNDOS);
            while (estaAbierto && segundosTranscurridos < SEGUNDOS_MAXIMOS_TRAMA_LENTA) {
                estaAbierto = enviarUnByte(salida) && sigueAbierta(entrada);
                segundosTranscurridos++;
            }
        }
        String resultadoFinal = estaAbierto ? CONEXION_SIGUIO_ABIERTA : CONEXION_CORTADA;
        REGISTRADOR.log(Level.INFO, RESULTADO_TRAMA_LENTA, new Object[] {segundosTranscurridos, resultadoFinal});
    }

    private static boolean enviarSinFallar(ClienteDePruebaProxy cliente) {
        boolean esRespondida = true;
        try {
            Mensaje peticion = ClienteDePruebaProxy.construirPeticion(AccionPermitida.LOGOUT)
                    .poner(CampoMensaje.TOKEN, TOKEN_FALSO);
            cliente.enviar(peticion);
        } catch (IOException e) {
            esRespondida = false;
        }
        return esRespondida;
    }

    private static boolean completaNegociacion(SSLSocket socket, X509Certificate certificadoCa) throws IOException {
        boolean esAceptada = true;
        socket.setSoTimeout(TIEMPO_NEGOCIACION_MILISEGUNDOS);
        try {
            CanalTlsComun.negociarConProxy(socket, certificadoCa);
        } catch (IOException | ViolacionSeguridadExcepcion e) {
            esAceptada = false;
        }
        return esAceptada;
    }

    private static boolean enviarUnByte(OutputStream salida) {
        boolean esEnviado = true;
        try {
            salida.write(BYTE_RELLENO);
            salida.flush();
        } catch (IOException e) {
            esEnviado = false;
        }
        return esEnviado;
    }

    private static boolean sigueAbierta(InputStream entrada) {
        boolean estaAbierto;
        try {
            estaAbierto = entrada.read() != FIN_DE_FLUJO;
        } catch (SocketTimeoutException e) {
            estaAbierto = true;
        } catch (IOException e) {
            estaAbierto = false;
        }
        return estaAbierto;
    }
}
