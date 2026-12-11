package securevault.comun;

public enum Decision {
    APROBADA("APROBADA"),
    RECHAZADA("RECHAZADA");

    private static final String DECISION_INVALIDA = "La decisión debe ser APROBADA o RECHAZADA";

    private final String codigo;

    Decision(String codigo) {
        this.codigo = codigo;
    }

    public static Decision desdeCodigo(String codigo) {
        Decision decisionEncontrada = null;
        for (Decision decision : values()) {
            if (decision.codigo.equals(codigo)) {
                decisionEncontrada = decision;
            }
        }
        if (decisionEncontrada == null) {
            throw new ValidacionExcepcion(DECISION_INVALIDA);
        }
        return decisionEncontrada;
    }

    public String getCodigo() {
        return codigo;
    }
}
