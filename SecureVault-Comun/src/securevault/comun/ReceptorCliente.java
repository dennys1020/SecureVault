package securevault.comun;

import java.security.PrivateKey;

public final class ReceptorCliente {

    private final PrivateKey llavePrivadaProxy;
    private final RepeticionValidador repeticionValidador = new RepeticionValidador();

    public ReceptorCliente(PrivateKey llavePrivadaProxy) {
        this.llavePrivadaProxy = llavePrivadaProxy;
    }

    public PeticionRecibida abrirPeticion(byte[] trama, long ahora) {
        String[] campos = FormatoTramaComun.dividir(trama, FormatoTramaClienteComun.CANTIDAD_CAMPOS_PETICION,
                FormatoTramaClienteComun.VERSION_PETICION);
        repeticionValidador.validar(campos[FormatoTramaClienteComun.INDICE_MARCA_TIEMPO],
                campos[FormatoTramaClienteComun.INDICE_NONCE], ahora);
        byte[] llaveSesion = CifradoHibridoComun.desenvolverLlave(llavePrivadaProxy,
                CriptoComun.desdeBase64(campos[FormatoTramaClienteComun.INDICE_LLAVE_ENVUELTA]));
        ContextoSesion contexto = new ContextoSesion(llaveSesion, campos[FormatoTramaClienteComun.INDICE_NONCE]);
        return new PeticionRecibida(descifrarCuerpo(campos, contexto), contexto);
    }

    public static byte[] sellarRespuesta(Mensaje respuesta, ContextoSesion contexto, long ahora) {
        String marcaTiempo = Long.toString(ahora);
        String encabezado = FormatoTramaClienteComun.construirEncabezadoRespuesta(marcaTiempo, contexto.getNonce());
        String cuerpo = CuerpoCifradoComun.cifrar(contexto.getLlaveSesion(), respuesta, encabezado);
        return FormatoTramaComun.unirComoBytes(FormatoTramaClienteComun.VERSION_RESPUESTA, marcaTiempo, cuerpo);
    }

    private static Mensaje descifrarCuerpo(String[] campos, ContextoSesion contexto) {
        String encabezado = FormatoTramaComun.unir(campos[FormatoTramaComun.INDICE_VERSION],
                campos[FormatoTramaClienteComun.INDICE_MARCA_TIEMPO], campos[FormatoTramaClienteComun.INDICE_NONCE],
                campos[FormatoTramaClienteComun.INDICE_LLAVE_ENVUELTA]);
        try {
            return CuerpoCifradoComun.descifrar(contexto.getLlaveSesion(),
                    campos[FormatoTramaClienteComun.INDICE_CUERPO_PETICION], encabezado);
        } catch (RuntimeException e) {
            contexto.close();
            throw e;
        }
    }
}
