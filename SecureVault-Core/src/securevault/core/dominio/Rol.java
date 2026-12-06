package securevault.core.dominio;

/** Los tres perfiles aislados del sistema. */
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
