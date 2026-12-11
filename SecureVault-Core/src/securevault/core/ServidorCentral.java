package securevault.core;

import securevault.comun.CanalSeguroProxy;
import securevault.comun.RegistroOperaciones;

import securevault.core.datos.BitacoraSeguridad;
import securevault.core.datos.ConexionBD;
import securevault.core.datos.RepositorioOrdenes;
import securevault.core.datos.RepositorioTokensRevocados;
import securevault.core.datos.RepositorioUsuarios;
import securevault.core.datos.ResultadoAuditoria;
import securevault.core.red.ManejadorConexion;
import securevault.core.seguridad.CifradoEnReposo;
import securevault.core.seguridad.TokenAcceso;
import securevault.core.servicio.Despachador;
import securevault.core.servicio.ServicioAuditoria;
import securevault.core.servicio.ServicioAutenticacion;
import securevault.core.servicio.ServicioOrdenes;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public final class ServidorCentral {

    private static final int HILOS = 16;
    private static final int CONEXIONES_EN_ESPERA = 64;
    private static final int INACTIVIDAD_MS = 60 * 1000;

    private ServidorCentral() {
    }

    public static void main(String[] argumentos) throws Exception {
        RegistroOperaciones.iniciar("servidor");
        try {
            ejecutar();
        } catch (Exception e) {
            RegistroOperaciones.error("ARRANQUE_SERVIDOR", e);
            throw e;
        }
    }

    private static void ejecutar() throws Exception {
        Configuracion configuracion = Configuracion.desdeEntorno();
        ConexionBD bd = new ConexionBD(configuracion.urlBd(), configuracion.usuarioBd(), configuracion.contrasenaBd());

        BitacoraSeguridad bitacora = new BitacoraSeguridad(bd);
        RepositorioUsuarios usuarios = new RepositorioUsuarios(bd);
        ServicioAutenticacion autenticacion = new ServicioAutenticacion(usuarios, new RepositorioTokensRevocados(bd),
                new TokenAcceso(configuracion.llaveToken()), bitacora);
        ServicioOrdenes ordenes = new ServicioOrdenes(new RepositorioOrdenes(bd), usuarios,
                new CifradoEnReposo(configuracion.llaveBd()), autenticacion, bitacora);
        Despachador despachador = new Despachador(autenticacion, ordenes, new ServicioAuditoria(bitacora), bitacora);
        CanalSeguroProxy canal = CanalSeguroProxy.desdeEntorno();

        ResultadoAuditoria auditoria = bitacora.verificarCadena();
        System.out.println(auditoria.integra()
                ? "Bitácora íntegra (" + auditoria.registrosRevisados() + " registros)"
                : "ALERTA: la bitácora está alterada desde el registro #" + auditoria.idRuptura());
        bitacora.registrar(null, "SISTEMA", "INICIO_SERVIDOR", BitacoraSeguridad.EXITO,
                "servidor iniciado", configuracion.host());

        ThreadPoolExecutor hilos = new ThreadPoolExecutor(HILOS, HILOS, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<Runnable>(CONEXIONES_EN_ESPERA));
        InetAddress ipProxy = InetAddress.getByName(configuracion.ipProxy());
        try (ServerSocket servidor = new ServerSocket(configuracion.puerto(), CONEXIONES_EN_ESPERA,
                InetAddress.getByName(configuracion.host()))) {
            RegistroOperaciones.evento("INICIO_SERVIDOR", "ESCUCHANDO");
            System.out.println("SecureVault-Core escuchando en " + configuracion.host() + ":" + configuracion.puerto());
            while (true) {
                Socket socket = servidor.accept();
                if (!ipProxy.equals(socket.getInetAddress())) {
                    RegistroOperaciones.aviso("CONEXION_SERVIDOR",
                            "ORIGEN_NO_PERMITIDO");
                    bitacora.registrarSinFallar(null, "-", "CONEXION_RECHAZADA", BitacoraSeguridad.RECHAZO,
                            "socket desde una IP que no es la del proxy", socket.getInetAddress().getHostAddress());
                    cerrar(socket);
                    continue;
                }
                socket.setSoTimeout(INACTIVIDAD_MS);
                try {
                    hilos.execute(new ManejadorConexion(socket, canal, despachador, bitacora));
                } catch (RejectedExecutionException e) {
                    cerrar(socket);
                }
            }
        }
    }

    private static void cerrar(Socket socket) {
        try {
            socket.close();
        } catch (IOException e) {

        }
    }
}
