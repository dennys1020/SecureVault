package securevault.consola;

import securevault.comun.CanalSeguroProxy;

import securevault.comun.ReceptorCliente;
import securevault.comun.SaludoProxy;

public final class ProxyAplicacion {

    private ProxyAplicacion() {
    }

    public static void main(String[] argumentos) throws Exception {
        ConfiguracionProxy configuracion = ConfiguracionProxy.desdeEntorno();
        AlmacenLlavesProxy llaves = AlmacenLlavesProxy.cargar(configuracion.rutaKeystore());
        ReenviadorServidor reenviador = new ReenviadorServidor(configuracion.servidorHost(),
                configuracion.servidorPuerto(), CanalSeguroProxy.desdeEntorno());
        ProcesadorPeticiones procesador = new ProcesadorPeticiones(new ReceptorCliente(llaves.llavePrivada()),
                reenviador);
        new ServidorProxy(configuracion, SaludoProxy.crear(llaves.certificado()), procesador).atender();
    }
}
