package securevault.comun;

import java.util.Arrays;

public final class ContextoSesion implements AutoCloseable {

    private static final byte CERO = 0;

    private final byte[] llaveSesion;
    private final String nonce;

    ContextoSesion(byte[] llaveSesion, String nonce) {
        this.llaveSesion = llaveSesion;
        this.nonce = nonce;
    }

    public static ContextoSesion nuevo() {
        return new ContextoSesion(CifradoHibrido.generarLlaveSesion(), ControlRepeticion.nuevoNonce());
    }

    byte[] llaveSesion() {
        return llaveSesion;
    }

    String nonce() {
        return nonce;
    }

    @Override
    public void close() {
        Arrays.fill(llaveSesion, CERO);
    }
}
