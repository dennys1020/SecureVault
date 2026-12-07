package securevault.comun;

import java.util.Arrays;

/**
 * Llave de sesión AES-256 y nonce de UNA petición. El cliente lo crea antes de enviar y lo usa para abrir la
 * respuesta; el proxy lo obtiene al abrir la petición y lo usa para cifrar la respuesta.
 * Al cerrarlo la llave se sobrescribe con ceros (usar con try-with-resources).
 */
public final class ContextoSesion implements AutoCloseable {

    private static final byte CERO = 0;

    private final byte[] llaveSesion;
    private final String nonce;

    ContextoSesion(byte[] llaveSesion, String nonce) {
        this.llaveSesion = llaveSesion;
        this.nonce = nonce;
    }

    /** Llave de sesión nueva (SecureRandom) y nonce nuevo, para una sola petición. */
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
