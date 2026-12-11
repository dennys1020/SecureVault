package securevault.consola;

import java.util.logging.Logger;

import securevault.comun.AccionPermitida;
import securevault.comun.CampoMensaje;
import securevault.comun.Mensaje;
import securevault.comun.PeticionRecibida;
import securevault.comun.ReceptorCliente;
import securevault.comun.RegistroOperacionesComun;

final class ProcesamientoPeticionesServicio {

    private static final Logger REGISTRADOR = Logger.getLogger(ProcesamientoPeticionesServicio.class.getName());

    private final ReceptorCliente receptorCliente;
    private final ReenvioServidorServicio reenvioServicio;
    private final byte[] saludo;

    ProcesamientoPeticionesServicio(ReceptorCliente receptorCliente, ReenvioServidorServicio reenvioServicio,
            byte[] saludo) {
        this.receptorCliente = receptorCliente;
        this.reenvioServicio = reenvioServicio;
        this.saludo = saludo.clone();
    }

    byte[] getSaludo() {
        return saludo.clone();
    }

    byte[] procesar(byte[] trama, String ipCliente) {
        try (PeticionRecibida peticion = receptorCliente.abrirPeticion(trama, System.currentTimeMillis())) {
            Mensaje mensaje = peticion.getMessage();
            AccionPermitida accion = AccionPermitida.desdeCodigo(mensaje.getTexto(CampoMensaje.ACCION));
            mensaje.poner(CampoMensaje.IP_CLIENTE, ipCliente);
            Mensaje respuesta = reenvioServicio.reenviar(mensaje);
            try {
                RegistroOperacionesComun.registrarRespuesta(REGISTRADOR, accion, respuesta);
                return ReceptorCliente.sellarRespuesta(respuesta, peticion.getContexto(), System.currentTimeMillis());
            } finally {
                respuesta.limpiar();
            }
        }
    }
}
