package securevault.comun;

import java.util.regex.Pattern;

public final class Descripcion {

    private static final Pattern FORMATO_DESCRIPCION = Pattern.compile("^[^|\\p{Cntrl}]{5,500}$");
    private static final String DESCRIPCION_INVALIDA = "Descripción inválida: de 5 a 500 caracteres y sin el símbolo |";

    private final String valor;

    public Descripcion(String valor) {
        boolean tieneFormatoValido = valor != null && FORMATO_DESCRIPCION.matcher(valor).matches();
        if (!tieneFormatoValido || !valor.equals(valor.trim())) {
            throw new ValidacionExcepcion(DESCRIPCION_INVALIDA);
        }
        this.valor = valor;
    }

    public String getValor() {
        return valor;
    }
}
