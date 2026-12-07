package securevault.core.dominio;

import securevault.comun.ExcepcionValidacion;

import java.util.Base64;

/** Primitiva de dominio: firma SHA256withRSA (llaves de 2048 a 4096 bits). */
public final class FirmaDigital {

    private static final int BYTES_MINIMOS = 256;
    private static final int BYTES_MAXIMOS = 512;

    private final byte[] bytes;

    public FirmaDigital(String base64) {
        byte[] leidos;
        try {
            leidos = Base64.getDecoder().decode(base64 == null ? "" : base64);
        } catch (IllegalArgumentException e) {
            throw new ExcepcionValidacion("Firma digital mal codificada");
        }
        if (leidos.length < BYTES_MINIMOS || leidos.length > BYTES_MAXIMOS) {
            throw new ExcepcionValidacion("Firma digital de tamaño inválido");
        }
        this.bytes = leidos;
    }

    public byte[] bytes() {
        return bytes.clone();
    }

    public String base64() {
        return Base64.getEncoder().encodeToString(bytes);
    }
}
