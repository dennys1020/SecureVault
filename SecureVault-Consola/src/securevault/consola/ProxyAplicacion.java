package securevault.consola;

import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.comun.CanalSeguroProxy;
import securevault.comun.ReceptorCliente;
import securevault.comun.RegistroOperacionesComun;
import securevault.comun.SaludoProxyComun;

public final class ProxyAplicacion {

    private static final Logger REGISTRADOR = Logger.getLogger(ProxyAplicacion.class.getName());
    private static final String NOMBRE_COMPONENTE = "proxy";
    private static final String ARRANQUE_FALLIDO = "ARRANQUE_PROXY | FALLO";

    private ProxyAplicacion() {
    }

    public static void main(String[] argumentos) throws Exception {
        RegistroOperacionesComun.iniciar(NOMBRE_COMPONENTE);
        RegistroOperacionesComun.habilitarSalidaConsola();
        try {
            run();
        } catch (Exception e) {
            REGISTRADOR.log(Level.SEVERE, ARRANQUE_FALLIDO, e);
            throw e;
        }
    }

    private static void run() throws Exception {
        ConfiguracionProxy configuracion = ConfiguracionProxy.desdeEntorno();
        AlmacenLlavesProxy almacen = AlmacenLlavesProxy.cargar(configuracion.getRutaAlmacen());
        ReenvioServidorServicio reenvioServicio = new ReenvioServidorServicio(configuracion,
                CanalSeguroProxy.desdeEntorno());
        ProcesamientoPeticionesServicio procesamientoPeticionesServicio = new ProcesamientoPeticionesServicio(
                new ReceptorCliente(almacen.getLlavePrivada()), reenvioServicio,
                SaludoProxyComun.crear(almacen.getCertificado()));
        new ServidorProxy(configuracion, procesamientoPeticionesServicio).escuchar();
    }
}
