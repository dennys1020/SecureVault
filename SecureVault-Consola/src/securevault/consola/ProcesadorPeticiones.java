package securevault.consola;

import securevault.comun.AccionPermitida;
import securevault.comun.Mensaje;
import securevault.comun.PeticionRecibida;
import securevault.comun.ReceptorCliente;

/**
 * Pasos 4 a 11 de la sección 6 del protocolo para una trama CLI1: la abre (formato, ventana, nonce, RSA-OAEP,
 * AES-GCM), aplica la lista blanca de acciones, sobrescribe ipCliente con la IP real, la reenvía al servidor y
 * cifra la respuesta. Una trama inválida lanza ExcepcionSeguridad o ExcepcionValidacion.
 */
final class ProcesadorPeticiones {

    private final ReceptorCliente receptor;
    private final ReenviadorServidor reenviador;

    ProcesadorPeticiones(ReceptorCliente receptor, ReenviadorServidor reenviador) {
        this.receptor = receptor;
        this.reenviador = reenviador;
    }

    byte[] procesar(byte[] trama, String ipCliente) {
        try (PeticionRecibida peticion = receptor.abrirPeticion(trama, System.currentTimeMillis())) {
            Mensaje mensaje = peticion.mensaje();
            AccionPermitida.desdeNombre(mensaje.texto(Mensaje.CAMPO_ACCION));
            mensaje.poner(Mensaje.CAMPO_IP_CLIENTE, ipCliente);
            Mensaje respuesta = reenviador.reenviar(mensaje);
            try {
                return ReceptorCliente.sellarRespuesta(respuesta, peticion.contexto(), System.currentTimeMillis());
            } finally {
                respuesta.limpiar();
            }
        }
    }
}
