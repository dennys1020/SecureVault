package securevault.core.dominio;

import securevault.comun.ExcepcionValidacion;

import java.util.regex.Pattern;

/**
 * Primitiva de dominio: milisegundos desde 1970 que el cliente incluye en lo que firma.
 * Una marca recibida debe estar a no más de 5 minutos del reloj del servidor,
 * para que una firma vieja no se pueda reenviar.
 */
public final class MarcaTiempo {

    private static final Pattern FORMATO = Pattern.compile("^\\d{13}$");
    private static final long TOLERANCIA_MS = 5 * 60 * 1000L;

    private final long milisegundos;

    private MarcaTiempo(long milisegundos) {
        this.milisegundos = milisegundos;
    }

    public static MarcaTiempo reciente(String texto, long ahora) {
        if (texto == null || !FORMATO.matcher(texto).matches()) {
            throw new ExcepcionValidacion("Marca de tiempo inválida");
        }
        long valor = Long.parseLong(texto);
        if (Math.abs(ahora - valor) > TOLERANCIA_MS) {
            throw new ExcepcionValidacion("Marca de tiempo fuera de la ventana permitida");
        }
        return new MarcaTiempo(valor);
    }

    public static MarcaTiempo almacenada(long milisegundos) {
        return new MarcaTiempo(milisegundos);
    }

    public long milisegundos() {
        return milisegundos;
    }
}
