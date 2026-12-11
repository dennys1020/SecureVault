package securevault.consola;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.comun.CanalSeguroProxy;
import securevault.comun.Mensaje;
import securevault.comun.TransporteTramasComun;
import securevault.comun.ValidacionExcepcion;
import securevault.comun.ViolacionSeguridadExcepcion;

final class ReenvioServidorServicio {

    static final String SERVICIO_NO_DISPONIBLE = "Servicio no disponible temporalmente";

    private static final Logger REGISTRADOR = Logger.getLogger(ReenvioServidorServicio.class.getName());
    private static final int TIEMPO_CONEXION_MILISEGUNDOS = 3 * 1000;
    private static final int TIEMPO_RESPUESTA_MILISEGUNDOS = 10 * 1000;
    private static final String SERVIDOR_NO_RESPONDE = "el servidor central no respondió";

    private final InetSocketAddress direccionServidor;
    private final CanalSeguroProxy canalServidor;
    private final InterruptorCircuito interruptorCircuito = new InterruptorCircuito();

    ReenvioServidorServicio(ConfiguracionProxy configuracion, CanalSeguroProxy canalServidor) {
        this.direccionServidor =
                new InetSocketAddress(configuracion.getHostServidor(), configuracion.getPuertoServidor());
        this.canalServidor = canalServidor;
    }

    Mensaje reenviar(Mensaje peticion) {
        Mensaje respuesta = Mensaje.error(SERVICIO_NO_DISPONIBLE);
        if (interruptorCircuito.permitePeticion(System.currentTimeMillis())) {
            respuesta = intentarReenviar(peticion);
        }
        return respuesta;
    }

    private Mensaje intentarReenviar(Mensaje peticion) {
        Mensaje respuesta;
        try (Socket socket = new Socket()) {
            socket.connect(direccionServidor, TIEMPO_CONEXION_MILISEGUNDOS);
            socket.setSoTimeout(TIEMPO_RESPUESTA_MILISEGUNDOS);
            respuesta = intercambiar(socket, peticion);
            interruptorCircuito.anotarExito();
        } catch (IOException | ViolacionSeguridadExcepcion | ValidacionExcepcion e) {
            interruptorCircuito.anotarFallo(System.currentTimeMillis());
            REGISTRADOR.log(Level.WARNING, SERVIDOR_NO_RESPONDE, e);
            respuesta = Mensaje.error(SERVICIO_NO_DISPONIBLE);
        }
        return respuesta;
    }

    private Mensaje intercambiar(Socket socket, Mensaje peticion) throws IOException {
        InputStream entrada = new BufferedInputStream(socket.getInputStream());
        OutputStream salida = new BufferedOutputStream(socket.getOutputStream());
        TransporteTramasComun.escribir(salida, canalServidor.sellar(peticion, System.currentTimeMillis()));
        byte[] trama = TransporteTramasComun.leer(entrada, CanalSeguroProxy.TAMANO_MAXIMO_TRAMA);
        return canalServidor.abrir(trama, System.currentTimeMillis());
    }
}
