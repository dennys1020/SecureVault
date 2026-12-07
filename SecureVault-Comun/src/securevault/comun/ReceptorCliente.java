package securevault.comun;

import java.security.PrivateKey;

/**
 * Lado del proxy del tramo cliente ↔ proxy: abre las tramas CLI1 con la llave privada del proxy y cifra las
 * respuestas CLI1R con la llave de sesión de cada petición.
 */
public final class ReceptorCliente {

    private final PrivateKey llavePrivadaProxy;
    private final ControlRepeticion controlRepeticion = new ControlRepeticion();

    public ReceptorCliente(PrivateKey llavePrivadaProxy) {
        this.llavePrivadaProxy = llavePrivadaProxy;
    }

    /**
     * Verifica formato, ventana de tiempo y nonce (replay); luego abre la llave de sesión con RSA-OAEP y el cuerpo
     * con AES-GCM. Cualquier falla lanza ExcepcionSeguridad (o ExcepcionValidacion si un campo no es Base64).
     */
    public PeticionRecibida abrirPeticion(byte[] trama, long ahora) {
        String[] partes = FormatoTrama.separar(trama, FormatoTramaCliente.CAMPOS_PETICION,
                FormatoTramaCliente.VERSION_PETICION);
        controlRepeticion.verificar(partes[FormatoTramaCliente.INDICE_MARCA_TIEMPO],
                partes[FormatoTramaCliente.INDICE_NONCE], ahora);
        byte[] llaveSesion = CifradoHibrido.desenvolverLlave(llavePrivadaProxy,
                Cripto.desdeB64(partes[FormatoTramaCliente.INDICE_LLAVE_ENVUELTA]));
        ContextoSesion contexto = new ContextoSesion(llaveSesion, partes[FormatoTramaCliente.INDICE_NONCE]);
        return new PeticionRecibida(descifrarCuerpo(partes, contexto), contexto);
    }

    /** Arma la trama CLI1R (sin el '\n' final) ligada al nonce de la petición. */
    public static byte[] sellarRespuesta(Mensaje respuesta, ContextoSesion contexto, long ahora) {
        String marcaTiempo = Long.toString(ahora);
        String encabezado = FormatoTramaCliente.encabezadoRespuesta(marcaTiempo, contexto.nonce());
        String cuerpo = CuerpoCifrado.cifrar(contexto.llaveSesion(), respuesta, encabezado);
        return FormatoTrama.unirEnBytes(FormatoTramaCliente.VERSION_RESPUESTA, marcaTiempo, cuerpo);
    }

    /** Si el cuerpo no se puede descifrar, borra la llave de sesión antes de propagar el rechazo. */
    private static Mensaje descifrarCuerpo(String[] partes, ContextoSesion contexto) {
        String encabezado = FormatoTrama.unir(partes[FormatoTrama.INDICE_VERSION],
                partes[FormatoTramaCliente.INDICE_MARCA_TIEMPO], partes[FormatoTramaCliente.INDICE_NONCE],
                partes[FormatoTramaCliente.INDICE_LLAVE_ENVUELTA]);
        try {
            return CuerpoCifrado.descifrar(contexto.llaveSesion(), partes[FormatoTramaCliente.INDICE_CUERPO_PETICION],
                    encabezado);
        } catch (RuntimeException e) {
            contexto.close();
            throw e;
        }
    }
}
