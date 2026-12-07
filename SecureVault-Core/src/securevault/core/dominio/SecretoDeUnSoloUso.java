package securevault.core.dominio;

import securevault.comun.ExcepcionValidacion;

import java.util.Arrays;

/**
 * Patrón Read-Once Object: guarda una contraseña o un PIN en un char[] que se puede leer una sola vez
 * y que se sobreescribe con ceros (Arrays.fill) al cerrar. Nunca se convierte a String.
 * Úsese siempre con try-with-resources.
 */
public final class SecretoDeUnSoloUso implements AutoCloseable {

    private static final int CONTRASENA_MINIMO = 8;
    private static final int CONTRASENA_MAXIMO = 128;
    private static final int LONGITUD_PIN = 6;

    private final char[] valor;
    private boolean consumido;

    private SecretoDeUnSoloUso(char[] valor) {
        this.valor = valor;
    }

    public static SecretoDeUnSoloUso contrasena(char[] valor) {
        if (valor == null || valor.length < CONTRASENA_MINIMO || valor.length > CONTRASENA_MAXIMO) {
            borrar(valor);
            throw new ExcepcionValidacion("Credenciales inválidas");
        }
        return new SecretoDeUnSoloUso(valor);
    }

    public static SecretoDeUnSoloUso pin(char[] valor) {
        boolean valido = valor != null && valor.length == LONGITUD_PIN;
        for (int i = 0; valido && i < valor.length; i++) {
            valido = valor[i] >= '0' && valor[i] <= '9';
        }
        if (!valido) {
            borrar(valor);
            throw new ExcepcionValidacion("El PIN debe tener 6 dígitos");
        }
        return new SecretoDeUnSoloUso(valor);
    }

    /** Entrega el arreglo una única vez. Quien lo recibe no debe guardarlo: close() lo borra. */
    public synchronized char[] leer() {
        if (consumido) {
            throw new IllegalStateException("El secreto ya fue leído");
        }
        consumido = true;
        return valor;
    }

    @Override
    public synchronized void close() {
        borrar(valor);
        consumido = true;
    }

    private static void borrar(char[] valor) {
        if (valor != null) {
            Arrays.fill(valor, '\0');
        }
    }
}
