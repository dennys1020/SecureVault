package securevault.consola;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** Acepta conexiones de clientes y las atiende con un pool de hilos de tamaño fijo. */
final class ServidorProxy {

    private static final int HILOS = 16;
    private static final int CONEXIONES_EN_ESPERA = 64;
    private static final long SIN_TIEMPO_DE_VIDA_EXTRA = 0L;
    private static final String ESCUCHANDO_EN = "SecureVault-Consola (proxy) escuchando en ";
    private static final String SEPARADOR_PUERTO = ":";
    private static final String SIN_HILOS_LIBRES = "conexión rechazada: no hay hilos libres";

    private final ConfiguracionProxy configuracion;
    private final byte[] saludo;
    private final ProcesadorPeticiones procesador;
    private final ThreadPoolExecutor hilos = new ThreadPoolExecutor(HILOS, HILOS, SIN_TIEMPO_DE_VIDA_EXTRA,
            TimeUnit.MILLISECONDS, new ArrayBlockingQueue<Runnable>(CONEXIONES_EN_ESPERA));

    ServidorProxy(ConfiguracionProxy configuracion, byte[] saludo, ProcesadorPeticiones procesador) {
        this.configuracion = configuracion;
        this.saludo = saludo;
        this.procesador = procesador;
    }

    void atender() throws IOException {
        try (ServerSocket servidor = new ServerSocket(configuracion.puerto(), CONEXIONES_EN_ESPERA,
                InetAddress.getByName(configuracion.host()))) {
            RegistroEventos.aviso(ESCUCHANDO_EN + configuracion.host() + SEPARADOR_PUERTO + configuracion.puerto());
            while (true) {
                despachar(servidor.accept());
            }
        }
    }

    private void despachar(Socket socket) {
        try {
            hilos.execute(new ManejadorCliente(socket, saludo, procesador));
        } catch (RejectedExecutionException e) {
            RegistroEventos.rechazo(socket.getInetAddress().getHostAddress(), SIN_HILOS_LIBRES);
            cerrar(socket);
        }
    }

    private static void cerrar(Socket socket) {
        try {
            socket.close();
        } catch (IOException e) {
            RegistroEventos.aviso(e.getClass().getSimpleName());
        }
    }
}
