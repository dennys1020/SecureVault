package securevault.comun;

import java.util.regex.Pattern;

public final class Descripcion {

    private static final Pattern FORMATO =
            Pattern.compile("^[^|\\p{Cntrl}]{5,500}$");

    private final String valor;

    public Descripcion(String valor) {
        if (valor == null || !FORMATO.matcher(valor).matches()
                || !valor.equals(valor.trim())) {
            throw new ExcepcionValidacion("Descripción inválida");
        }
        this.valor = valor;
    }

    public String valor() {
        return valor;
    }
}
