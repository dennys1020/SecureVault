package securevault.comun;

import java.security.PublicKey;

public final class CanalCliente {

    public static final int TAMANO_MAXIMO_TRAMA = 1024 * 1024;

    private final PublicKey llavePublicaProxy;

    public CanalCliente(PublicKey llavePublicaProxy) {
        this.llavePublicaProxy = llavePublicaProxy;
    }

    public static Mensaje abrirRespuesta(byte[] trama, ContextoSesion contexto) {
        String[] campos = FormatoTramaComun.dividir(trama, FormatoTramaClienteComun.CANTIDAD_CAMPOS_RESPUESTA,
                FormatoTramaClienteComun.VERSION_RESPUESTA);
        String encabezado = FormatoTramaClienteComun.construirEncabezadoRespuesta(
                campos[FormatoTramaClienteComun.INDICE_MARCA_TIEMPO], contexto.getNonce());
        return CuerpoCifradoComun.descifrar(contexto.getLlaveSesion(),
                campos[FormatoTramaClienteComun.INDICE_CUERPO_RESPUESTA], encabezado);
    }

    public byte[] sellarPeticion(Mensaje mensaje, ContextoSesion contexto, long ahora) {
        String llaveEnvuelta = CriptoComun.aBase64(
                CifradoHibridoComun.envolverLlave(llavePublicaProxy, contexto.getLlaveSesion()));
        String encabezado = FormatoTramaComun.unir(FormatoTramaClienteComun.VERSION_PETICION, Long.toString(ahora),
                contexto.getNonce(), llaveEnvuelta);
        String cuerpo = CuerpoCifradoComun.cifrar(contexto.getLlaveSesion(), mensaje, encabezado);
        return FormatoTramaComun.unirComoBytes(encabezado, cuerpo);
    }
}
