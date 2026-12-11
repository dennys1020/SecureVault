package securevault.comun;


public enum Rol {
    OPERADOR,
    AUTORIZADOR,
    AUDITOR;

    public static Rol desdeTexto(String texto) {
        for (Rol rol : values()) {
            if (rol.name().equals(texto)) {
                return rol;
            }
        }
        throw new ExcepcionValidacion("Rol inválido");
    }
}
