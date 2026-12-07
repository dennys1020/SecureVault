package securevault.core.dominio;

import securevault.comun.Cripto;
import securevault.comun.ExcepcionValidacion;


/** Primitiva de dominio: documento de respaldo de 1 byte a 512 KB. Se firma por su SHA-256. */
public final class DocumentoRespaldo {

    public static final int TAMANO_MAXIMO = 512 * 1024;

    private final byte[] contenido;

    public DocumentoRespaldo(byte[] contenido) {
        if (contenido == null || contenido.length == 0 || contenido.length > TAMANO_MAXIMO) {
            throw new ExcepcionValidacion("El documento de respaldo debe medir entre 1 byte y 512 KB");
        }
        this.contenido = contenido.clone();
    }

    public byte[] contenido() {
        return contenido.clone();
    }

    public String hashHex() {
        return Cripto.sha256Hex(contenido);
    }
}
