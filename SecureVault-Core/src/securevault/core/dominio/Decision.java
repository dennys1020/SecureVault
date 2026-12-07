package securevault.core.dominio;

import securevault.comun.ExcepcionValidacion;

/** Resultado que el Autorizador firma sobre una orden pendiente. */
public enum Decision {
    APROBADA,
    RECHAZADA;

    public static Decision desdeTexto(String texto) {
        for (Decision decision : values()) {
            if (decision.name().equals(texto)) {
                return decision;
            }
        }
        throw new ExcepcionValidacion("La decisión debe ser APROBADA o RECHAZADA");
    }
}
