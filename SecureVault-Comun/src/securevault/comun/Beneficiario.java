package securevault.comun;

import java.util.regex.Pattern;

public final class Beneficiario {

    private static final Pattern FORMATO_BENEFICIARIO = Pattern.compile("^[\\p{L}\\p{N} .,'&-]{3,120}$");
    private static final String BENEFICIARIO_INVALIDO =
            "Beneficiario inválido: de 3 a 120 caracteres; solo letras, números, espacios y . , ' & -";

    private final String valor;

    public Beneficiario(String valor) {
        boolean tieneFormatoValido = valor != null && FORMATO_BENEFICIARIO.matcher(valor).matches();
        if (!tieneFormatoValido || !valor.equals(valor.trim())) {
            throw new ValidacionExcepcion(BENEFICIARIO_INVALIDO);
        }
        this.valor = valor;
    }

    public String getValor() {
        return valor;
    }
}
