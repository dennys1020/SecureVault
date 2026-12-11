package securevault.nucleo.dominio;

import java.util.Arrays;

import securevault.comun.ValidacionExcepcion;

public final class SecretoDeUnSoloUso implements AutoCloseable {

    private static final int LONGITUD_MINIMA_CONTRASENA = 8;
    private static final int LONGITUD_MAXIMA_CONTRASENA = 128;
    private static final int LONGITUD_PIN = 6;
    private static final char CARACTER_NULO = '\0';
    private static final char PRIMER_DIGITO = '0';
    private static final char ULTIMO_DIGITO = '9';
    private static final String CREDENCIALES_INVALIDAS = "Credenciales inválidas";
    private static final String PIN_INVALIDO = "El código debe tener 6 dígitos";
    private static final String YA_LEIDO = "El secreto ya fue leído";

    private final char[] valor;
    private boolean estaConsumido;

    private SecretoDeUnSoloUso(char[] valor) {
        this.valor = valor;
    }

    public static SecretoDeUnSoloUso deContrasena(char[] valor) {
        boolean tieneLongitudValida = valor != null && valor.length >= LONGITUD_MINIMA_CONTRASENA;
        if (!tieneLongitudValida || valor.length > LONGITUD_MAXIMA_CONTRASENA) {
            borrar(valor);
            throw new ValidacionExcepcion(CREDENCIALES_INVALIDAS);
        }
        return new SecretoDeUnSoloUso(valor);
    }

    public static SecretoDeUnSoloUso dePin(char[] valor) {
        boolean esValido = valor != null && valor.length == LONGITUD_PIN;
        for (int i = 0; esValido && i < valor.length; i++) {
            esValido = valor[i] >= PRIMER_DIGITO && valor[i] <= ULTIMO_DIGITO;
        }
        if (!esValido) {
            borrar(valor);
            throw new ValidacionExcepcion(PIN_INVALIDO);
        }
        return new SecretoDeUnSoloUso(valor);
    }

    public synchronized char[] leer() {
        if (estaConsumido) {
            throw new IllegalStateException(YA_LEIDO);
        }
        estaConsumido = true;
        return valor;
    }

    @Override
    public synchronized void close() {
        borrar(valor);
        estaConsumido = true;
    }

    private static void borrar(char[] valor) {
        if (valor != null) {
            Arrays.fill(valor, CARACTER_NULO);
        }
    }
}
