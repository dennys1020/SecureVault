package securevault.core.dominio;

import securevault.comun.ExcepcionValidacion;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.regex.Pattern;

/**
 * Primitiva de dominio: monto positivo con hasta 2 decimales y un tope de 10,000,000.00.
 * Su forma canónica (la que se firma) siempre lleva 2 decimales: "1500.00".
 */
public final class Monto {

    private static final Pattern FORMATO = Pattern.compile("^\\d{1,8}(\\.\\d{1,2})?$");
    private static final BigDecimal MAXIMO = new BigDecimal("10000000.00");

    private final BigDecimal valor;

    public Monto(String texto) {
        if (texto == null || !FORMATO.matcher(texto).matches()) {
            throw new ExcepcionValidacion("Monto inválido");
        }
        BigDecimal leido = new BigDecimal(texto).setScale(2, RoundingMode.UNNECESSARY);
        if (leido.signum() <= 0 || leido.compareTo(MAXIMO) > 0) {
            throw new ExcepcionValidacion("El monto debe ser mayor a 0 y no mayor a 10,000,000.00");
        }
        this.valor = leido;
    }

    public static Monto desdeBaseDeDatos(BigDecimal almacenado) {
        return new Monto(almacenado.setScale(2, RoundingMode.UNNECESSARY).toPlainString());
    }

    public BigDecimal valor() {
        return valor;
    }

    public String canonico() {
        return valor.toPlainString();
    }
}
