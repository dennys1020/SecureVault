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
import java.net.Socket;

/**
 * Reenvía cada petición ya validada al servidor central configurado (único destino posible) por el canal
 * PSK + HMAC-SHA256 y devuelve su respuesta. Si el servidor no responde o su respuesta no es válida, devuelve
 * un error genérico en lugar de propagar el detalle al cliente.
 */
final class ReenviadorServidor {

    static final String SERVICIO_NO_DISPONIBLE = "Servicio no disponible temporalmente";

    private static final String SERVIDOR_SIN_RESPUESTA = "el servidor central no respondió: ";

    private final String servidorHost;
    private final int servidorPuerto;
    private final CanalSeguroProxy canalServidor;

    ReenviadorServidor(String servidorHost, int servidorPuerto, CanalSeguroProxy canalServidor) {
        this.servidorHost = servidorHost;
        this.servidorPuerto = servidorPuerto;
        this.canalServidor = canalServidor;
    }

    Mensaje reenviar(Mensaje peticion) {
        Mensaje respuesta;
        try (Socket socket = new Socket(servidorHost, servidorPuerto);
             InputStream entrada = new BufferedInputStream(socket.getInputStream());
             OutputStream salida = new BufferedOutputStream(socket.getOutputStream())) {
            TransporteTramas.escribir(salida, canalServidor.sellar(peticion, System.currentTimeMillis()));
            byte[] trama = TransporteTramas.leer(entrada, CanalSeguroProxy.TAMANO_MAXIMO_TRAMA);
            respuesta = canalServidor.abrir(trama, System.currentTimeMillis());
        } catch (IOException | ExcepcionSeguridad | ExcepcionValidacion e) {
            RegistroEventos.aviso(SERVIDOR_SIN_RESPUESTA + e.getClass().getSimpleName());
            respuesta = Mensaje.error(SERVICIO_NO_DISPONIBLE);
        }
        return respuesta;
    }
}
