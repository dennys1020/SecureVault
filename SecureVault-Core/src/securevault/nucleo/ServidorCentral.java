package securevault.nucleo;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.comun.CanalSeguroProxy;
import securevault.comun.RegistroOperacionesComun;
import securevault.nucleo.correo.ClienteSmtp;
import securevault.nucleo.correo.NotificadorCorreoServicio;
import securevault.nucleo.red.TareaConexionProxy;
import securevault.nucleo.repositorio.ConexionBaseDatosAdministrador;
import securevault.nucleo.repositorio.RegistroRepositorios;
import securevault.nucleo.seguridad.CifradoEnReposo;
import securevault.nucleo.seguridad.CodigoVerificacionServicio;
import securevault.nucleo.seguridad.TokenAccesoServicio;
import securevault.nucleo.servicio.AuditoriaServicio;
import securevault.nucleo.servicio.AutenticacionServicio;
import securevault.nucleo.servicio.DespachadorServicio;
import securevault.nucleo.servicio.OrdenServicio;

public final class ServidorCentral {

    private static final Logger REGISTRADOR = Logger.getLogger(ServidorCentral.class.getName());
    private static final String NOMBRE_COMPONENTE = "servidor";
    private static final String ACCION_ARRANQUE = "ARRANQUE_SERVIDOR";
    private static final int CANTIDAD_HILOS = 16;
    private static final int CONEXIONES_PENDIENTES = 64;
    private static final long SIN_CONEXION_PERSISTENTE_EXTRA = 0L;
    private static final int TIEMPO_INACTIVIDAD_MILISEGUNDOS = 60 * 1000;
    private static final String ESCUCHANDO_EN = "SecureVault-Core escuchando en {0}:{1}";
    private static final String ORIGEN_NO_PERMITIDO = "CONEXION_SERVIDOR | ORIGEN_NO_PERMITIDO";
    private static final String NO_PROVIENE_DEL_PROXY = "socket desde una IP que no es la del proxy";
    private static final String SIN_HILOS_LIBRES = "CONEXION_SERVIDOR | SIN_HILOS_LIBRES";
    private static final String SOCKET_NO_CERRADO = "No se pudo cerrar el socket rechazado";

    private final ConfiguracionServidor configuracion;
    private final DespachadorServicio despachadorServicio;
    private final CanalSeguroProxy canalProxy;
    private final ThreadPoolExecutor hilosTrabajo = new ThreadPoolExecutor(CANTIDAD_HILOS, CANTIDAD_HILOS,
            SIN_CONEXION_PERSISTENTE_EXTRA, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<Runnable>(CONEXIONES_PENDIENTES));

    private ServidorCentral(ConfiguracionServidor configuracion, DespachadorServicio despachadorServicio) {
        this.configuracion = configuracion;
        this.despachadorServicio = despachadorServicio;
        this.canalProxy = CanalSeguroProxy.desdeEntorno();
    }

    public static void main(String[] argumentos) throws Exception {
        RegistroOperacionesComun.iniciar(NOMBRE_COMPONENTE);
        RegistroOperacionesComun.habilitarSalidaConsola();
        try {
            run();
        } catch (Exception e) {
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, ACCION_ARRANQUE, e);
            throw e;
        }
    }

    private static void run() throws Exception {
        ConfiguracionServidor configuracion = ConfiguracionServidor.desdeEntorno();
        RegistroRepositorios registroRepositorios = new RegistroRepositorios(new ConexionBaseDatosAdministrador(
                configuracion.getUrlBaseDatos(), configuracion.getUsuarioBaseDatos(),
                configuracion.getContrasenaBaseDatos()));
        NotificadorCorreoServicio notificadorCorreoServicio = new NotificadorCorreoServicio(new ClienteSmtp(
                configuracion.getHostSmtp(), configuracion.getPuertoSmtp(), configuracion.getCorreoRemitente(),
                configuracion.getContrasenaCorreo()));
        AutenticacionServicio autenticacionServicio = new AutenticacionServicio(registroRepositorios,
                new TokenAccesoServicio(configuracion.getLlaveToken()), new CodigoVerificacionServicio(),
                notificadorCorreoServicio);
        OrdenServicio ordenServicio = new OrdenServicio(registroRepositorios,
                new CifradoEnReposo(configuracion.getLlaveBaseDatos()), autenticacionServicio);
        AuditoriaServicio auditoriaServicio =
                new AuditoriaServicio(registroRepositorios.getBitacoraSeguridadRepositorio());
        DespachadorServicio despachadorServicio = new DespachadorServicio(autenticacionServicio, ordenServicio,
                auditoriaServicio);
        ServidorCentral servidor = new ServidorCentral(configuracion, despachadorServicio);
        auditoriaServicio.registrarInicioServidor(configuracion.getHost());
        servidor.escuchar();
    }

    private void escuchar() throws IOException {
        InetAddress direccionProxy = InetAddress.getByName(configuracion.getIpProxy());
        try (ServerSocket socketServidor = new ServerSocket(configuracion.getPuerto(), CONEXIONES_PENDIENTES,
                InetAddress.getByName(configuracion.getHost()))) {
            REGISTRADOR.log(Level.INFO, ESCUCHANDO_EN,
                    new Object[] {configuracion.getHost(), Integer.toString(configuracion.getPuerto())});
            while (true) {
                despachar(socketServidor.accept(), direccionProxy);
            }
        }
    }

    private void despachar(Socket socket, InetAddress direccionProxy) throws IOException {
        if (direccionProxy.equals(socket.getInetAddress())) {
            socket.setSoTimeout(TIEMPO_INACTIVIDAD_MILISEGUNDOS);
            try {
                hilosTrabajo.execute(new TareaConexionProxy(socket, canalProxy, despachadorServicio));
            } catch (RejectedExecutionException e) {
                REGISTRADOR.log(Level.WARNING, SIN_HILOS_LIBRES);
                close(socket);
            }
        } else {
            REGISTRADOR.log(Level.WARNING, ORIGEN_NO_PERMITIDO);
            String ipOrigen = socket.getInetAddress().getHostAddress();
            despachadorServicio.registrarConexionRechazada(NO_PROVIENE_DEL_PROXY, ipOrigen);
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
