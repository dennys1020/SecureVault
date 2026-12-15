package securevault.comun;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.regex.Pattern;

public final class Monto {

    private static final Pattern FORMATO_MONTO = Pattern.compile("^\\d{1,8}(\\.\\d{1,2})?$");
    private static final BigDecimal VALOR_MAXIMO = new BigDecimal("10000000.00");
    private static final int DECIMALES = 2;
    private static final int SIGNO_CERO = 0;
    private static final String MONTO_INVALIDO =
            "Monto inválido: escribe solo números con hasta 2 decimales, por ejemplo 1250.00 (sin $ ni comas).";
    private static final String MONTO_FUERA_DE_RANGO = "El monto debe ser mayor a 0 y no mayor a 10,000,000.00";

    private final BigDecimal valor;

    public Monto(String texto) {
        if (texto == null || !FORMATO_MONTO.matcher(texto).matches()) {
            throw new ValidacionExcepcion(MONTO_INVALIDO);
        }
        BigDecimal valorInterpretado = new BigDecimal(texto).setScale(DECIMALES, RoundingMode.UNNECESSARY);
        boolean esPositivo = valorInterpretado.signum() > SIGNO_CERO;
        if (!esPositivo || valorInterpretado.compareTo(VALOR_MAXIMO) > 0) {
            throw new ValidacionExcepcion(MONTO_FUERA_DE_RANGO);
        }
        this.valor = valorInterpretado;
    }

    public static Monto desdeBaseDatos(BigDecimal valorAlmacenado) {
        return new Monto(valorAlmacenado.setScale(DECIMALES, RoundingMode.UNNECESSARY).toPlainString());
    }

    public BigDecimal getValor() {
        return valor;
    }

    public String aTextoCanonico() {
        return valor.toPlainString();
    }
}
