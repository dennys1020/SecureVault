package securevault.comun;

import java.util.Base64;

public final class VariablesEntornoComun {

    private static final String VARIABLE_FALTANTE = "Falta la variable de entorno ";
    private static final String LA_VARIABLE = "La variable ";
    private static final String NO_BASE64 = " no es Base64 válido";
    private static final String NO_ENTERO = " no es un número entero";
    private static final String DEBE_TENER = " debe tener ";
    private static final String AL_MENOS = "al menos ";
    private static final String BYTES = " bytes";

    private VariablesEntornoComun() {
    }

    public static String getRequerida(String nombre) {
        String valor = System.getenv(nombre);
        if (estaEnBlanco(valor)) {
            throw new IllegalStateException(VARIABLE_FALTANTE + nombre);
        }
        return valor.trim();
    }

    public static String getOpcional(String nombre, String valorPredeterminado) {
        String valor = System.getenv(nombre);
        return estaEnBlanco(valor) ? valorPredeterminado : valor.trim();
    }

    public static int getEnteroOpcional(String nombre, int valorPredeterminado) {
        String valor = getOpcional(nombre, Integer.toString(valorPredeterminado));
        try {
            return Integer.parseInt(valor);
        } catch (NumberFormatException e) {
            throw new IllegalStateException(LA_VARIABLE + nombre + NO_ENTERO, e);
        }
    }

    public static byte[] getLlaveConLongitudMinima(String nombre, int bytesMinimos) {
        byte[] llave = decodificarLlave(nombre);
        if (llave.length < bytesMinimos) {
            throw new IllegalStateException(LA_VARIABLE + nombre + DEBE_TENER + AL_MENOS + bytesMinimos + BYTES);
        }
        return llave;
    }

    public static byte[] getLlaveConLongitudExacta(String nombre, int bytes) {
        byte[] llave = decodificarLlave(nombre);
        if (llave.length != bytes) {
            throw new IllegalStateException(LA_VARIABLE + nombre + DEBE_TENER + bytes + BYTES);
        }
        return llave;
    }

    private static byte[] decodificarLlave(String nombre) {
        try {
            return Base64.getDecoder().decode(getRequerida(nombre));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(LA_VARIABLE + nombre + NO_BASE64, e);
        }
    }

    private static boolean estaEnBlanco(String valor) {
        return valor == null || valor.trim().isEmpty();
    }
}
