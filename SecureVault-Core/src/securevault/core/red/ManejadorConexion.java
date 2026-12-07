package securevault.core.red;

import securevault.comun.Mensaje;
import securevault.comun.CanalSeguroProxy;
import securevault.comun.ExcepcionSeguridad;
import securevault.comun.ExcepcionValidacion;

import securevault.core.datos.BitacoraSeguridad;
import securevault.core.servicio.Despachador;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;

/**
 * Atiende un socket del Proxy. Cada trama se verifica (HMAC, ventana, nonce) antes de leer su contenido;
 * la primera trama inválida se registra en la bitácora y la conexión se cierra sin responder.
 */
public final class ManejadorConexion implements Runnable {

    private final Socket socket;
    private final CanalSeguroProxy canal;
    private final Despachador despachador;
    private final BitacoraSeguridad bitacora;

    public ManejadorConexion(Socket socket, CanalSeguroProxy canal, Despachador despachador,
                             BitacoraSeguridad bitacora) {
        this.socket = socket;
        this.canal = canal;
        this.despachador = despachador;
        this.bitacora = bitacora;
    }

    @Override
    public void run() {
        String ipProxy = socket.getInetAddress().getHostAddress();
        try (Socket conexion = socket;
             InputStream entrada = new BufferedInputStream(conexion.getInputStream());
             OutputStream salida = new BufferedOutputStream(conexion.getOutputStream())) {
            while (true) {
                Mensaje peticion;
                try {
                    byte[] trama = CanalSeguroProxy.leerTrama(entrada);
                    if (trama == null) {
                        return;
                    }
                    peticion = canal.abrir(trama, System.currentTimeMillis());
                } catch (ExcepcionSeguridad e) {
                    bitacora.registrarSinFallar(null, "-", "CONEXION_RECHAZADA", BitacoraSeguridad.RECHAZO,
                            e.getDetalleInterno(), ipProxy);
                    return;
                } catch (ExcepcionValidacion e) {
                    bitacora.registrarSinFallar(null, "-", "CONEXION_RECHAZADA", BitacoraSeguridad.RECHAZO,
                            "contenido descifrado mal formado", ipProxy);
                    return;
                }
                Mensaje respuesta;
                try {
                    respuesta = despachador.atender(peticion);
                } finally {
                    peticion.limpiar();
                }
                salida.write(canal.sellar(respuesta, System.currentTimeMillis()));
                salida.write('\n');
                salida.flush();
            }
        } catch (SocketTimeoutException e) {
            // conexión inactiva: se cierra
        } catch (IOException e) {
            System.err.println("Conexión con " + ipProxy + " terminada: " + e.getClass().getSimpleName());
        }
    }
}
