package securevault.comun;

import java.util.regex.Pattern;

public final class Beneficiario {

    private static final Pattern FORMATO =
            Pattern.compile("^[\\p{L}\\p{N} .,'&-]{3,120}$");

    private final String valor;

    public Beneficiario(String valor) {
        if (valor == null || !FORMATO.matcher(valor).matches()
                || !valor.equals(valor.trim())) {
            throw new ExcepcionValidacion("Beneficiario inválido");
        }
        this.valor = valor;
    }

    public String valor() {
        return valor;
    }
}
