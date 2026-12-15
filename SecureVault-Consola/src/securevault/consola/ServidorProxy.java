package securevault.consola;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;

import securevault.comun.CanalTlsComun;

final class ServidorProxy {

    private static final Logger REGISTRADOR = Logger.getLogger(ServidorProxy.class.getName());
    private static final int CANTIDAD_HILOS = 16;
    private static final int CONEXIONES_PENDIENTES = 64;
    private static final long SIN_CONEXION_PERSISTENTE_EXTRA = 0L;
    private static final String ESCUCHANDO_EN = "SecureVault-Consola (proxy) escuchando con TLS en {0}:{1}";
    private static final String SIN_HILOS_LIBRES = "conexión rechazada: no hay hilos libres";
    private static final String SOCKET_NO_CERRADO = "No se pudo cerrar el socket rechazado";

    private final ConfiguracionProxy configuracion;
    private final SSLServerSocketFactory fabricaSocketsTls;
    private final ProcesamientoPeticionesServicio procesamientoPeticionesServicio;
    private final AccesoConexionValidador accesoValidador;
    private final ThreadPoolExecutor hilosTrabajo = new ThreadPoolExecutor(CANTIDAD_HILOS, CANTIDAD_HILOS,
            SIN_CONEXION_PERSISTENTE_EXTRA, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<Runnable>(CONEXIONES_PENDIENTES));

    ServidorProxy(ConfiguracionProxy configuracion, SSLServerSocketFactory fabricaSocketsTls,
            ProcesamientoPeticionesServicio procesamientoPeticionesServicio) {
        this.configuracion = configuracion;
        this.fabricaSocketsTls = fabricaSocketsTls;
        this.procesamientoPeticionesServicio = procesamientoPeticionesServicio;
        this.accesoValidador = new AccesoConexionValidador(configuracion.getPeticionesPorSegundo(),
                configuracion.getConexionesPorIp());
    }

    void escuchar() throws IOException {
        try (SSLServerSocket socketServidor = (SSLServerSocket) fabricaSocketsTls.createServerSocket(
                configuracion.getPuerto(), CONEXIONES_PENDIENTES, InetAddress.getByName(configuracion.getHost()))) {
            CanalTlsComun.restringirProtocolos(socketServidor);
            REGISTRADOR.log(Level.INFO, ESCUCHANDO_EN,
                    new Object[] {configuracion.getHost(), Integer.toString(configuracion.getPuerto())});
            while (true) {
                despachar((SSLSocket) socketServidor.accept());
            }
        }
    }

    private void despachar(SSLSocket socket) {
        String direccionIp = socket.getInetAddress().getHostAddress();
        String motivoRechazo = accesoValidador.admitirConexion(direccionIp, System.currentTimeMillis());
        if (AccesoConexionValidador.SIN_MOTIVO.equals(motivoRechazo)) {
            asignarHilo(socket, direccionIp);
        } else {
            TareaSesionCliente.registrarRechazo(direccionIp, motivoRechazo);
            close(socket);
        }
    }

    private void asignarHilo(SSLSocket socket, String direccionIp) {
        try {
            hilosTrabajo.execute(new TareaSesionCliente(socket, procesamientoPeticionesServicio, accesoValidador));
        } catch (RejectedExecutionException e) {
            TareaSesionCliente.registrarRechazo(direccionIp, SIN_HILOS_LIBRES);
            accesoValidador.liberarConexion(direccionIp);
            close(socket);
        }
    }

    private static void close(Socket socket) {
        try {
            socket.close();
        } catch (IOException e) {
            REGISTRADOR.log(Level.WARNING, SOCKET_NO_CERRADO, e);
        }
    }
}
