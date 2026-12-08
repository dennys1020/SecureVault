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

/**
 * Atiende la conexión de un cliente: envía el saludo CERT1 y procesa sus tramas una por una. La primera trama
 * inválida se registra en la consola y la conexión se cierra sin responder.
 */
final class ManejadorCliente implements Runnable {

    private static final String CLIENTE_CERRO_LA_CONEXION = " cerró la conexión";
    private static final String CONEXION_TERMINADA = " conexión terminada: ";

    private final Socket socket;
    private final byte[] saludo;
    private final ProcesadorPeticiones procesador;

    ManejadorCliente(Socket socket, byte[] saludo, ProcesadorPeticiones procesador) {
        this.socket = socket;
        this.saludo = saludo;
        this.procesador = procesador;
    }

    @Override
    public void run() {
        String ipCliente = socket.getInetAddress().getHostAddress();
        try (Socket conexion = socket;
             InputStream entrada = new BufferedInputStream(conexion.getInputStream());
             OutputStream salida = new BufferedOutputStream(conexion.getOutputStream())) {
            TransporteTramas.escribir(salida, saludo);
            atenderPeticiones(entrada, salida, ipCliente);
        } catch (ExcepcionSeguridad e) {
            RegistroEventos.rechazo(ipCliente, e.getDetalleInterno());
        } catch (ExcepcionValidacion e) {
            RegistroEventos.rechazo(ipCliente, e.getMessage());
        } catch (EOFException e) {
            RegistroEventos.aviso(ipCliente + CLIENTE_CERRO_LA_CONEXION);
        } catch (IOException e) {
            RegistroEventos.aviso(ipCliente + CONEXION_TERMINADA + e.getClass().getSimpleName());
        }
    }

    /** Termina con EOFException cuando el cliente cierra la conexión. */
    private void atenderPeticiones(InputStream entrada, OutputStream salida, String ipCliente) throws IOException {
        while (true) {
            byte[] trama = TransporteTramas.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA);
            TransporteTramas.escribir(salida, procesador.procesar(trama, ipCliente));
        }
    }
}
