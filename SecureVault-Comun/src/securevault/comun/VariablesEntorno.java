package securevault.comun;

import java.util.Base64;

/**
 * Lectura de la configuración desde variables de entorno: ningún secreto vive en el código ni en archivos del repo.
 * Cualquier valor faltante o inválido lanza IllegalStateException y el programa no arranca.
 */
public final class VariablesEntorno {

    private static final String FALTA_LA_VARIABLE = "Falta la variable de entorno ";
    private static final String LA_VARIABLE = "La variable ";
    private static final String NO_ES_BASE64 = " no es Base64 válido";
    private static final String NO_ES_ENTERO = " no es un número entero";
    private static final String DEBE_TENER = " debe tener ";
    private static final String AL_MENOS = "al menos ";
    private static final String BYTES = " bytes";

    private VariablesEntorno() {
    }

    public static String requerida(String nombre) {
        String valor = System.getenv(nombre);
        if (estaVacia(valor)) {
            throw new IllegalStateException(FALTA_LA_VARIABLE + nombre);
        }
        return valor.trim();
    }

    public static String opcional(String nombre, String porDefecto) {
        String valor = System.getenv(nombre);
        return estaVacia(valor) ? porDefecto : valor.trim();
    }

    public static int enteroOpcional(String nombre, int porDefecto) {
        String valor = opcional(nombre, Integer.toString(porDefecto));
        try {
            return Integer.parseInt(valor);
        } catch (NumberFormatException e) {
            throw new IllegalStateException(LA_VARIABLE + nombre + NO_ES_ENTERO);
        }
    }

    /** Llave en Base64 de al menos bytesMinimos bytes (por ejemplo, una PSK). */
    public static byte[] llaveConMinimo(String nombre, int bytesMinimos) {
        byte[] llave = decodificarLlave(nombre);
        if (llave.length < bytesMinimos) {
            throw new IllegalStateException(LA_VARIABLE + nombre + DEBE_TENER + AL_MENOS + bytesMinimos + BYTES);
        }
        return llave;
    }

    /** Llave en Base64 de exactamente "bytes" bytes (por ejemplo, una llave AES-256). */
    public static byte[] llaveExacta(String nombre, int bytes) {
        byte[] llave = decodificarLlave(nombre);
        if (llave.length != bytes) {
            throw new IllegalStateException(LA_VARIABLE + nombre + DEBE_TENER + bytes + BYTES);
        }
        return llave;
    }

    private static byte[] decodificarLlave(String nombre) {
        try {
            return Base64.getDecoder().decode(requerida(nombre));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(LA_VARIABLE + nombre + NO_ES_BASE64);
        }
    }

    private static boolean estaVacia(String valor) {
        return valor == null || valor.trim().isEmpty();
    }
}
