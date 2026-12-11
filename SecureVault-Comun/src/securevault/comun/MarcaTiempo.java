package securevault.comun;

import java.util.regex.Pattern;

public final class MarcaTiempo {

    private static final Pattern FORMATO_MARCA_TIEMPO = Pattern.compile("^\\d{13}$");
    private static final long TOLERANCIA_MILISEGUNDOS = 5 * 60 * 1000L;
    private static final String MARCA_TIEMPO_INVALIDA = "Marca de tiempo inválida";
    private static final String MARCA_TIEMPO_FUERA_DE_VENTANA = "Marca de tiempo fuera de la ventana permitida";

    private final long milisegundos;

    private MarcaTiempo(long milisegundos) {
        this.milisegundos = milisegundos;
    }

    public static MarcaTiempo desdeTextoReciente(String texto, long ahora) {
        if (texto == null || !FORMATO_MARCA_TIEMPO.matcher(texto).matches()) {
            throw new ValidacionExcepcion(MARCA_TIEMPO_INVALIDA);
        }
        long valor = Long.parseLong(texto);
        if (Math.abs(ahora - valor) > TOLERANCIA_MILISEGUNDOS) {
            throw new ValidacionExcepcion(MARCA_TIEMPO_FUERA_DE_VENTANA);
        }
        return new MarcaTiempo(valor);
    }

    public static MarcaTiempo desdeMilisegundosAlmacenados(long milisegundos) {
        return new MarcaTiempo(milisegundos);
    }

    public long getMilisegundos() {
        return milisegundos;
    }
}
