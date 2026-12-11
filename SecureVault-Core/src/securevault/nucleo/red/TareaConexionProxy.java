package securevault.nucleo.red;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.comun.CanalSeguroProxy;
import securevault.comun.Mensaje;
import securevault.comun.RegistroOperacionesComun;
import securevault.comun.TransporteTramasComun;
import securevault.comun.ValidacionExcepcion;
import securevault.comun.ViolacionSeguridadExcepcion;
import securevault.nucleo.servicio.DespachadorServicio;

public final class TareaConexionProxy implements Runnable {

    private static final Logger REGISTRADOR = Logger.getLogger(TareaConexionProxy.class.getName());
    private static final String ACCION_CONEXION = "CONEXION_SERVIDOR";
    private static final String CONEXION_RECHAZADA = "CONEXION_SERVIDOR | RECHAZO";
    private static final String MENSAJE_INVALIDO = "CONEXION_SERVIDOR | MENSAJE_INVALIDO";
    private static final String TIEMPO_AGOTADO = "CONEXION_SERVIDOR | TIEMPO_AGOTADO";
    private static final String PROXY_CONECTADO = "CONEXION_SERVIDOR | PROXY_CONECTADO {0}";
    private static final String PROXY_DESCONECTADO = "CONEXION_SERVIDOR | PROXY_DESCONECTADO {0}";
    private static final String CONTENIDO_MALFORMADO = "contenido descifrado mal formado";

    private final Socket socket;
    private final CanalSeguroProxy canalProxy;
    private final DespachadorServicio despachadorServicio;

    public TareaConexionProxy(Socket socket, CanalSeguroProxy canalProxy, DespachadorServicio despachadorServicio) {
        this.socket = socket;
        this.canalProxy = canalProxy;
        this.despachadorServicio = despachadorServicio;
    }

    @Override
    public void run() {
        String ipProxy = socket.getInetAddress().getHostAddress();
        REGISTRADOR.log(Level.INFO, PROXY_CONECTADO, ipProxy);
        try (Socket conexion = socket;
                InputStream entrada = new BufferedInputStream(conexion.getInputStream());
                OutputStream salida = new BufferedOutputStream(conexion.getOutputStream())) {
            boolean estaAbierto = true;
            while (estaAbierto) {
                estaAbierto = atenderSiguienteTrama(entrada, salida, ipProxy);
            }
        } catch (SocketTimeoutException e) {
            REGISTRADOR.log(Level.WARNING, TIEMPO_AGOTADO);
        } catch (IOException e) {
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, ACCION_CONEXION, e);
        } finally {
            REGISTRADOR.log(Level.INFO, PROXY_DESCONECTADO, ipProxy);
        }
    }

    private boolean atenderSiguienteTrama(InputStream entrada, OutputStream salida, String ipProxy) throws IOException {
        byte[] trama = CanalSeguroProxy.leerTrama(entrada);
        boolean estaAbierto = trama != null;
        if (estaAbierto) {
            Mensaje peticion = abrirPeticion(trama, ipProxy);
            estaAbierto = peticion != null;
            if (estaAbierto) {
                Mensaje respuesta;
                try {
                    respuesta = despachadorServicio.manejar(peticion);
                } finally {
                    peticion.limpiar();
                }
                TransporteTramasComun.escribir(salida, canalProxy.sellar(respuesta, System.currentTimeMillis()));
            }
        }
        return estaAbierto;
    }

    private Mensaje abrirPeticion(byte[] trama, String ipProxy) {
        Mensaje peticion = null;
        try {
            peticion = canalProxy.abrir(trama, System.currentTimeMillis());
        } catch (ViolacionSeguridadExcepcion e) {
            REGISTRADOR.log(Level.WARNING, CONEXION_RECHAZADA);
            despachadorServicio.registrarConexionRechazada(e.getDetalleInterno(), ipProxy);
        } catch (ValidacionExcepcion e) {
            REGISTRADOR.log(Level.WARNING, MENSAJE_INVALIDO);
            despachadorServicio.registrarConexionRechazada(CONTENIDO_MALFORMADO, ipProxy);
        }
        return peticion;
    }
}
