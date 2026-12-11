package securevault.comun;

import java.security.PrivateKey;

public final class ReceptorCliente {

    private final PrivateKey llavePrivadaProxy;
    private final ControlRepeticion controlRepeticion = new ControlRepeticion();

    public ReceptorCliente(PrivateKey llavePrivadaProxy) {
        this.llavePrivadaProxy = llavePrivadaProxy;
    }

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

    public static byte[] sellarRespuesta(Mensaje respuesta, ContextoSesion contexto, long ahora) {
        String marcaTiempo = Long.toString(ahora);
        String encabezado = FormatoTramaCliente.encabezadoRespuesta(marcaTiempo, contexto.nonce());
        String cuerpo = CuerpoCifrado.cifrar(contexto.llaveSesion(), respuesta, encabezado);
        return FormatoTrama.unirEnBytes(FormatoTramaCliente.VERSION_RESPUESTA, marcaTiempo, cuerpo);
    }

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
