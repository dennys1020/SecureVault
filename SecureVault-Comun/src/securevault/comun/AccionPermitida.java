package securevault.comun;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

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

    public static AccionPermitida desdeNombre(String nombre) {
        AccionPermitida accion = POR_NOMBRE.get(nombre);
        if (accion == null) {
            throw new ExcepcionValidacion(ACCION_DESCONOCIDA);
        }
        return accion;
    }
}
