package securevault.comun;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

public enum AccionPermitida {
    SOLICITAR_CODIGO_ACCESO("SOLICITAR_CODIGO_ACCESO"),
    LOGIN("LOGIN"),
    LOGOUT("LOGOUT"),
    REGISTRAR_LLAVE("REGISTRAR_LLAVE"),
    CREAR_ORDEN("CREAR_ORDEN"),
    LISTAR_MIS_ORDENES("LISTAR_MIS_ORDENES"),
    LISTAR_PENDIENTES("LISTAR_PENDIENTES"),
    OBTENER_ORDEN("OBTENER_ORDEN"),
    SOLICITAR_CODIGO_DECISION("SOLICITAR_CODIGO_DECISION"),
    DECIDIR_ORDEN("DECIDIR_ORDEN"),
    LISTAR_BITACORA("LISTAR_BITACORA"),
    AUDITAR_BITACORA("AUDITAR_BITACORA");

    private static final String ACCION_DESCONOCIDA = "Acción desconocida";
    private static final Map<String, AccionPermitida> ACCIONES_POR_CODIGO;

    private final String codigo;

    static {
        Map<String, AccionPermitida> accionesPorCodigo = new HashMap<>();
        for (AccionPermitida accion : values()) {
            accionesPorCodigo.put(accion.codigo, accion);
        }
        ACCIONES_POR_CODIGO = Collections.unmodifiableMap(accionesPorCodigo);
    }

    AccionPermitida(String codigo) {
        this.codigo = codigo;
    }

    public static AccionPermitida desdeCodigo(String codigo) {
        AccionPermitida accion = ACCIONES_POR_CODIGO.get(codigo);
        if (accion == null) {
            throw new ValidacionExcepcion(ACCION_DESCONOCIDA);
        }
        return accion;
    }

    public String getCodigo() {
        return codigo;
    }
}
