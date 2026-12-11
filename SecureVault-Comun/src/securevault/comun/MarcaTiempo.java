package securevault.comun;

import java.util.regex.Pattern;

public final class MarcaTiempo {

    private static final Pattern FORMATO =
            Pattern.compile("^\\d{13}$");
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
            throw new ExcepcionValidacion(
                    "Marca de tiempo fuera de la ventana permitida");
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
