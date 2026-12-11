package securevault.comun;

public enum Rol {
    OPERADOR("OPERADOR"),
    AUTORIZADOR("AUTORIZADOR"),
    AUDITOR("AUDITOR");

    private static final String ROL_INVALIDO = "Rol inválido";

    private final String codigo;

    Rol(String codigo) {
        this.codigo = codigo;
    }

    public static Rol desdeCodigo(String codigo) {
        Rol rolEncontrado = null;
        for (Rol rol : values()) {
            if (rol.codigo.equals(codigo)) {
                rolEncontrado = rol;
            }
        }
        if (rolEncontrado == null) {
            throw new ValidacionExcepcion(ROL_INVALIDO);
        }
        return rolEncontrado;
    }

    public String getCodigo() {
        return codigo;
    }
}
