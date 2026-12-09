package securevault.consola;

import securevault.comun.CanalCliente;
import securevault.comun.ExcepcionSeguridad;
import securevault.comun.ExcepcionValidacion;
import securevault.comun.TransporteTramas;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;

/**
 * Atiende la conexión de un cliente: envía el saludo CERT1 y procesa sus tramas una por una, aplicando el rate
 * limiting y el tiempo máximo por trama. La primera trama inválida se registra en la consola y la conexión se
 * cierra sin responder. Al terminar, libera el lugar de la IP en el control de conexiones.
 */
final class ManejadorCliente implements Runnable {

    private static final String CLIENTE_CERRO_LA_CONEXION = " cerró la conexión";
    private static final String CONEXION_TERMINADA = " conexión terminada: ";
    private static final String TIEMPO_AGOTADO = "tiempo agotado (inactividad o trama demasiado lenta)";

    private final Socket socket;
    private final byte[] saludo;
    private final ProcesadorPeticiones procesador;
    private final ControlAcceso controlAcceso;

    ManejadorCliente(Socket socket, byte[] saludo, ProcesadorPeticiones procesador, ControlAcceso controlAcceso) {
        this.socket = socket;
        this.saludo = saludo;
        this.procesador = procesador;
        this.controlAcceso = controlAcceso;
    }

    @Override
    public void run() {
        String ipCliente = socket.getInetAddress().getHostAddress();
        try (Socket conexion = socket) {
            EntradaConPlazo entradaConPlazo = new EntradaConPlazo(conexion);
            OutputStream salida = new BufferedOutputStream(conexion.getOutputStream());
            TransporteTramas.escribir(salida, saludo);
            atenderPeticiones(entradaConPlazo, salida, ipCliente);
        } catch (ExcepcionSeguridad e) {
            RegistroEventos.rechazo(ipCliente, e.getDetalleInterno());
        } catch (ExcepcionValidacion e) {
            RegistroEventos.rechazo(ipCliente, e.getMessage());
        } catch (SocketTimeoutException e) {
            RegistroEventos.rechazo(ipCliente, TIEMPO_AGOTADO);
        } catch (EOFException e) {
            RegistroEventos.aviso(ipCliente + CLIENTE_CERRO_LA_CONEXION);
        } catch (IOException e) {
            RegistroEventos.aviso(ipCliente + CONEXION_TERMINADA + e.getClass().getSimpleName());
        } finally {
            controlAcceso.liberarConexion(ipCliente);
        }
    }

    /** Termina con EOFException cuando el cliente cierra la conexión. */
    private void atenderPeticiones(EntradaConPlazo entradaConPlazo, OutputStream salida, String ipCliente)
            throws IOException {
        InputStream entrada = new BufferedInputStream(entradaConPlazo);
        while (true) {
            byte[] trama = TransporteTramas.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA);
            entradaConPlazo.terminarTrama();
            controlAcceso.verificarPeticion(ipCliente, System.currentTimeMillis());
            TransporteTramas.escribir(salida, procesador.procesar(trama, ipCliente));
        }
    }
}
