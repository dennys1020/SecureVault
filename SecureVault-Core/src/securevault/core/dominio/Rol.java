package securevault.core.dominio;

import securevault.comun.ExcepcionValidacion;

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
