package securevault.comun;

import java.util.regex.Pattern;

public final class IdOrden {

    private static final Pattern FORMATO_ID_ORDEN = Pattern.compile("^[1-9]\\d{0,17}$");
    private static final String ID_ORDEN_INVALIDO = "Identificador de orden inválido";
    private static final long VALOR_MINIMO = 1L;

    private final long valor;

    public IdOrden(String texto) {
        if (texto == null || !FORMATO_ID_ORDEN.matcher(texto).matches()) {
            throw new ValidacionExcepcion(ID_ORDEN_INVALIDO);
        }
        this.valor = Long.parseLong(texto);
    }

    public IdOrden(long valor) {
        if (valor < VALOR_MINIMO) {
            throw new ValidacionExcepcion(ID_ORDEN_INVALIDO);
        }
        this.valor = valor;
    }

    public long getValor() {
        return valor;
    }
}
