package securevault.comun;

public final class DocumentoRespaldo {

    public static final int TAMANO_MAXIMO_BYTES = 512 * 1024;

    private static final int TAMANO_VACIO = 0;
    private static final String TAMANO_INVALIDO = "El documento de respaldo debe medir entre 1 byte y 512 KB";

    private final byte[] contenido;

    public DocumentoRespaldo(byte[] contenido) {
        boolean estaVacio = contenido == null || contenido.length == TAMANO_VACIO;
        if (estaVacio || contenido.length > TAMANO_MAXIMO_BYTES) {
            throw new ValidacionExcepcion(TAMANO_INVALIDO);
        }
        this.contenido = contenido.clone();
    }

    public byte[] getContenido() {
        return contenido.clone();
    }

    public String getSha256Hex() {
        return CriptoComun.sha256Hex(contenido);
    }
}
