package securevault.comun;

import java.security.PublicKey;

/**
 * Lado del cliente JavaFX del tramo cliente ↔ proxy (cifrado híbrido RSA-OAEP + AES-256/GCM).
 *
 * Uso por petición:
 * <pre>
 * try (ContextoSesion contexto = ContextoSesion.nuevo()) {
 *     TransporteTramas.escribir(salida, canal.sellarPeticion(mensaje, contexto, System.currentTimeMillis()));
 *     Mensaje respuesta = CanalCliente.abrirRespuesta(
 *             TransporteTramas.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA), contexto);
 * }
 * </pre>
 */
public final class CanalCliente {

    /** Tope de tamaño de las tramas CLI1 y CLI1R (1 MiB), para el proxy y el cliente. */
    public static final int TAMANO_MAXIMO_TRAMA = 1024 * 1024;

    private final PublicKey llavePublicaProxy;

    /** La llave pública debe venir de ValidadorCertificadoProxy.validar, nunca de un certificado sin validar. */
    public CanalCliente(PublicKey llavePublicaProxy) {
        this.llavePublicaProxy = llavePublicaProxy;
    }

    /** Arma la trama CLI1 (sin el '\n' final) con la llave de sesión del contexto envuelta para el proxy. */
    public byte[] sellarPeticion(Mensaje mensaje, ContextoSesion contexto, long ahora) {
        String llaveEnvuelta = Cripto.b64(CifradoHibrido.envolverLlave(llavePublicaProxy, contexto.llaveSesion()));
        String encabezado = FormatoTrama.unir(FormatoTramaCliente.VERSION_PETICION, Long.toString(ahora),
                contexto.nonce(), llaveEnvuelta);
        String cuerpo = CuerpoCifrado.cifrar(contexto.llaveSesion(), mensaje, encabezado);
        return FormatoTrama.unirEnBytes(encabezado, cuerpo);
    }

    /** Abre la trama CLI1R; lanza ExcepcionSeguridad si fue alterada o no corresponde a la petición del contexto. */
    public static Mensaje abrirRespuesta(byte[] trama, ContextoSesion contexto) {
        String[] partes = FormatoTrama.separar(trama, FormatoTramaCliente.CAMPOS_RESPUESTA,
                FormatoTramaCliente.VERSION_RESPUESTA);
        String encabezado = FormatoTramaCliente.encabezadoRespuesta(partes[FormatoTramaCliente.INDICE_MARCA_TIEMPO],
                contexto.nonce());
        return CuerpoCifrado.descifrar(contexto.llaveSesion(), partes[FormatoTramaCliente.INDICE_CUERPO_RESPUESTA],
                encabezado);
    }
}
