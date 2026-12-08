package securevault.consola;

import securevault.comun.ReceptorCliente;
import securevault.comun.SaludoProxy;

/**
 * SecureVault-Consola: proxy / firewall de aplicación entre los clientes JavaFX y el servidor central.
 * Protocolo completo en docs/protocolo-cliente-proxy.md.
 */
public final class ProxyAplicacion {

    private ProxyAplicacion() {
    }

    public static void main(String[] argumentos) throws Exception {
        ConfiguracionProxy configuracion = ConfiguracionProxy.desdeEntorno();
        AlmacenLlavesProxy llaves = AlmacenLlavesProxy.cargar(configuracion.rutaKeystore());
        ReenviadorServidor reenviador = new ReenviadorServidor(configuracion.servidorHost(),
                configuracion.servidorPuerto(), configuracion.crearCanalServidor());
        ProcesadorPeticiones procesador = new ProcesadorPeticiones(new ReceptorCliente(llaves.llavePrivada()),
                reenviador);
        new ServidorProxy(configuracion, SaludoProxy.crear(llaves.certificado()), procesador).atender();
    }
}
