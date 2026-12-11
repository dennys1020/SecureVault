package securevault.comun;

import java.security.PublicKey;

public final class CanalCliente {

    public static final int TAMANO_MAXIMO_TRAMA = 1024 * 1024;

    private final PublicKey llavePublicaProxy;

    public CanalCliente(PublicKey llavePublicaProxy) {
        this.llavePublicaProxy = llavePublicaProxy;
    }

    public byte[] sellarPeticion(Mensaje mensaje, ContextoSesion contexto, long ahora) {
        String llaveEnvuelta = Cripto.b64(CifradoHibrido.envolverLlave(llavePublicaProxy, contexto.llaveSesion()));
        String encabezado = FormatoTrama.unir(FormatoTramaCliente.VERSION_PETICION, Long.toString(ahora),
                contexto.nonce(), llaveEnvuelta);
        String cuerpo = CuerpoCifrado.cifrar(contexto.llaveSesion(), mensaje, encabezado);
        return FormatoTrama.unirEnBytes(encabezado, cuerpo);
    }

    public static Mensaje abrirRespuesta(byte[] trama, ContextoSesion contexto) {
        String[] partes = FormatoTrama.separar(trama, FormatoTramaCliente.CAMPOS_RESPUESTA,
                FormatoTramaCliente.VERSION_RESPUESTA);
        String encabezado = FormatoTramaCliente.encabezadoRespuesta(partes[FormatoTramaCliente.INDICE_MARCA_TIEMPO],
                contexto.nonce());
        return CuerpoCifrado.descifrar(contexto.llaveSesion(), partes[FormatoTramaCliente.INDICE_CUERPO_RESPUESTA],
                encabezado);
    }
}
