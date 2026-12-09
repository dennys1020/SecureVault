package securevault.consola;

import securevault.comun.CanalSeguroProxy;
import securevault.comun.ExcepcionSeguridad;
import securevault.comun.ExcepcionValidacion;
import securevault.comun.Mensaje;
import securevault.comun.TransporteTramas;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * Reenvía cada petición ya validada al servidor central configurado (único destino posible) por el canal
 * PSK + HMAC-SHA256 y devuelve su respuesta. Con timeouts de conexión y de respuesta, y un circuit breaker: si el
 * servidor no responde, el cliente recibe un error genérico sin el detalle.
 */
final class ReenviadorServidor {

    static final String SERVICIO_NO_DISPONIBLE = "Servicio no disponible temporalmente";

    private static final int TIEMPO_CONEXION_MS = 3 * 1000;
    private static final int TIEMPO_RESPUESTA_MS = 10 * 1000;
    private static final String SERVIDOR_SIN_RESPUESTA = "el servidor central no respondió: ";

    private final InetSocketAddress servidor;
    private final CanalSeguroProxy canalServidor;
    private final InterruptorCircuito interruptor = new InterruptorCircuito();

    ReenviadorServidor(String servidorHost, int servidorPuerto, CanalSeguroProxy canalServidor) {
        this.servidor = new InetSocketAddress(servidorHost, servidorPuerto);
        this.canalServidor = canalServidor;
    }

    Mensaje reenviar(Mensaje peticion) {
        Mensaje respuesta = Mensaje.error(SERVICIO_NO_DISPONIBLE);
        if (interruptor.permitePaso(System.currentTimeMillis())) {
            respuesta = intentarReenvio(peticion);
        }
        return respuesta;
    }

    private Mensaje intentarReenvio(Mensaje peticion) {
        Mensaje respuesta;
        try (Socket socket = new Socket()) {
            socket.connect(servidor, TIEMPO_CONEXION_MS);
            socket.setSoTimeout(TIEMPO_RESPUESTA_MS);
            respuesta = intercambiar(socket, peticion);
            interruptor.registrarExito();
        } catch (IOException | ExcepcionSeguridad | ExcepcionValidacion e) {
            interruptor.registrarFallo(System.currentTimeMillis());
            RegistroEventos.aviso(SERVIDOR_SIN_RESPUESTA + e.getClass().getSimpleName());
            respuesta = Mensaje.error(SERVICIO_NO_DISPONIBLE);
        }
        return respuesta;
    }

    private Mensaje intercambiar(Socket socket, Mensaje peticion) throws IOException {
        InputStream entrada = new BufferedInputStream(socket.getInputStream());
        OutputStream salida = new BufferedOutputStream(socket.getOutputStream());
        TransporteTramas.escribir(salida, canalServidor.sellar(peticion, System.currentTimeMillis()));
        byte[] trama = TransporteTramas.leer(entrada, CanalSeguroProxy.TAMANO_MAXIMO_TRAMA);
        return canalServidor.abrir(trama, System.currentTimeMillis());
    }
}
