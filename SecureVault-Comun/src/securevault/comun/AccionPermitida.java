package securevault.comun;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * Lista blanca de acciones del sistema (Default Deny). Es la única definición: el proxy rechaza cualquier otra
 * antes de reenviarla y el servidor la usa para asignar permisos por rol.
 */
public enum AccionPermitida {
    LOGIN,
    LOGOUT,
    REGISTRAR_LLAVE,
    CREAR_ORDEN,
    LISTAR_MIS_ORDENES,
    LISTAR_PENDIENTES,
    OBTENER_ORDEN,
    DECIDIR_ORDEN,
    LISTAR_BITACORA,
    AUDITAR_BITACORA;

    private static final String ACCION_DESCONOCIDA = "Acción desconocida";
    private static final Map<String, AccionPermitida> POR_NOMBRE;

    static {
        Map<String, AccionPermitida> porNombre = new HashMap<>();
        for (AccionPermitida accion : values()) {
            porNombre.put(accion.name(), accion);
        }
        POR_NOMBRE = Collections.unmodifiableMap(porNombre);
    }

    /** Lanza ExcepcionValidacion si el nombre no es exactamente una de las acciones permitidas. */
    public static AccionPermitida desdeNombre(String nombre) {
        AccionPermitida accion = POR_NOMBRE.get(nombre);
        if (accion == null) {
            throw new ExcepcionValidacion(ACCION_DESCONOCIDA);
        }
        return accion;
    }
}
