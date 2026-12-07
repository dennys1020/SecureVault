package securevault.core.dominio;

import securevault.comun.ExcepcionValidacion;

import java.util.regex.Pattern;

/** Primitiva de dominio: identificador positivo de una orden. */
public final class IdOrden {

    private static final Pattern FORMATO = Pattern.compile("^[1-9]\\d{0,17}$");

    private final long valor;

    public IdOrden(String texto) {
        if (texto == null || !FORMATO.matcher(texto).matches()) {
            throw new ExcepcionValidacion("Identificador de orden inválido");
        }
        this.valor = Long.parseLong(texto);
    }

    public IdOrden(long valor) {
        if (valor <= 0) {
            throw new ExcepcionValidacion("Identificador de orden inválido");
        }
        this.valor = valor;
    }

    public long valor() {
        return valor;
    }
}
