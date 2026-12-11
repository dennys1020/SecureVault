package securevault.consola;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.comun.CanalCliente;
import securevault.comun.TransporteTramasComun;
import securevault.comun.ValidacionExcepcion;
import securevault.comun.ViolacionSeguridadExcepcion;

final class TareaSesionCliente implements Runnable {

    private static final Logger REGISTRADOR = Logger.getLogger(TareaSesionCliente.class.getName());
    private static final String CONEXION_RECHAZADA = "RECHAZO | {0} | {1}";
    private static final String CLIENTE_CERRO_CONEXION = "{0} cerró la conexión";
    private static final String CONEXION_TERMINADA = "{0} conexión terminada: {1}";
    private static final String TIEMPO_AGOTADO = "tiempo agotado (inactividad o trama demasiado lenta)";

    private final Socket socket;
    private final ProcesamientoPeticionesServicio procesamientoPeticionesServicio;
    private final AccesoConexionValidador accesoValidador;

    TareaSesionCliente(Socket socket, ProcesamientoPeticionesServicio procesamientoPeticionesServicio,
            AccesoConexionValidador accesoValidador) {
        this.socket = socket;
        this.procesamientoPeticionesServicio = procesamientoPeticionesServicio;
        this.accesoValidador = accesoValidador;
    }

    static void registrarRechazo(String ipCliente, String motivo) {
        REGISTRADOR.log(Level.WARNING, CONEXION_RECHAZADA, new Object[] {ipCliente, motivo});
    }

    @Override
    public void run() {
        String ipCliente = socket.getInetAddress().getHostAddress();
        try (Socket conexion = socket) {
            EntradaConPlazo entradaConPlazo = new EntradaConPlazo(conexion);
            OutputStream salida = new BufferedOutputStream(conexion.getOutputStream());
            TransporteTramasComun.escribir(salida, procesamientoPeticionesServicio.getSaludo());
            atenderPeticiones(entradaConPlazo, salida, ipCliente);
        } catch (ViolacionSeguridadExcepcion e) {
            registrarRechazo(ipCliente, e.getDetalleInterno());
        } catch (ValidacionExcepcion e) {
            registrarRechazo(ipCliente, e.getMessage());
        } catch (SocketTimeoutException e) {
            registrarRechazo(ipCliente, TIEMPO_AGOTADO);
        } catch (EOFException e) {
            REGISTRADOR.log(Level.INFO, CLIENTE_CERRO_CONEXION, ipCliente);
        } catch (IOException e) {
            REGISTRADOR.log(Level.WARNING, CONEXION_TERMINADA, new Object[] {ipCliente, e.getClass().getSimpleName()});
        } finally {
            accesoValidador.liberarConexion(ipCliente);
        }
    }

    private void atenderPeticiones(EntradaConPlazo entradaConPlazo, OutputStream salida, String ipCliente)
            throws IOException {
        InputStream entrada = new BufferedInputStream(entradaConPlazo);
        while (true) {
            byte[] trama = TransporteTramasComun.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA);
            entradaConPlazo.terminarTrama();
            accesoValidador.validarPeticion(ipCliente, System.currentTimeMillis());
            TransporteTramasComun.escribir(salida, procesamientoPeticionesServicio.procesar(trama, ipCliente));
        }
    }
}
