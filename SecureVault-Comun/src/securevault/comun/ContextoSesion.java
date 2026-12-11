package securevault.comun;

import java.util.Arrays;

public final class ContextoSesion implements AutoCloseable {

    private static final byte BYTE_CERO = 0;

    private final byte[] llaveSesion;
    private final String nonce;

    ContextoSesion(byte[] llaveSesion, String nonce) {
        this.llaveSesion = llaveSesion;
        this.nonce = nonce;
    }

    public static ContextoSesion crearNuevo() {
        return new ContextoSesion(CifradoHibridoComun.generarLlaveSesion(), RepeticionValidador.generarNonce());
    }

    @Override
    public void close() {
        Arrays.fill(llaveSesion, BYTE_CERO);
    }

    byte[] getLlaveSesion() {
        return llaveSesion;
    }

    String getNonce() {
        return nonce;
    }
}
