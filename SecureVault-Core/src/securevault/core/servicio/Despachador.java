package securevault.core.servicio;

import securevault.core.datos.BitacoraSeguridad;
import securevault.core.dominio.ExcepcionValidacion;
import securevault.core.dominio.Rol;
import securevault.core.red.Mensaje;
import securevault.core.seguridad.ExcepcionSeguridad;

import java.sql.SQLException;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Punto único por el que pasa toda petición ya descifrada: valida token, revisa permisos por rol
 * (menor privilegio), enruta al servicio y deja en la bitácora cada rechazo.
 */
public final class Despachador {

    private static final Map<String, Set<Rol>> PERMISOS;
    private static final Pattern ACCION = Pattern.compile("^[A-Z_]{3,30}$");
    private static final Pattern IP = Pattern.compile("^[0-9A-Fa-f:.]{2,45}$");
    private static final Pattern USUARIO = Pattern.compile("^[a-z][a-z0-9_]{3,29}$");

    static {
        Map<String, Set<Rol>> permisos = new HashMap<>();
        permisos.put("LOGOUT", EnumSet.allOf(Rol.class));
        permisos.put("REGISTRAR_LLAVE", EnumSet.allOf(Rol.class));
        permisos.put("CREAR_ORDEN", EnumSet.of(Rol.OPERADOR));
        permisos.put("LISTAR_MIS_ORDENES", EnumSet.of(Rol.OPERADOR));
        permisos.put("LISTAR_PENDIENTES", EnumSet.of(Rol.AUTORIZADOR));
        permisos.put("OBTENER_ORDEN", EnumSet.of(Rol.AUTORIZADOR));
        permisos.put("DECIDIR_ORDEN", EnumSet.of(Rol.AUTORIZADOR));
        permisos.put("LISTAR_BITACORA", EnumSet.of(Rol.AUDITOR));
        permisos.put("AUDITAR_BITACORA", EnumSet.of(Rol.AUDITOR));
        PERMISOS = Collections.unmodifiableMap(permisos);
    }

    private final ServicioAutenticacion autenticacion;
    private final ServicioOrdenes ordenes;
    private final ServicioAuditoria auditoria;
    private final BitacoraSeguridad bitacora;

    public Despachador(ServicioAutenticacion autenticacion, ServicioOrdenes ordenes, ServicioAuditoria auditoria,
                       BitacoraSeguridad bitacora) {
        this.autenticacion = autenticacion;
        this.ordenes = ordenes;
        this.auditoria = auditoria;
        this.bitacora = bitacora;
    }

    public Mensaje atender(Mensaje peticion) {
        String ip = peticion.textoOpcional("ipCliente", "desconocida");
        if (!IP.matcher(ip).matches()) {
            ip = "invalida";
        }
        String accion = "DESCONOCIDA";
        Sesion sesion = null;
        try {
            String solicitada = peticion.texto("accion");
            if (!ACCION.matcher(solicitada).matches()) {
                throw new ExcepcionValidacion("Acción desconocida");
            }
            accion = solicitada;
            if ("LOGIN".equals(accion)) {
                return autenticacion.iniciarSesion(peticion, ip);
            }
            Set<Rol> permitidos = PERMISOS.get(accion);
            if (permitidos == null) {
                throw new ExcepcionValidacion("Acción desconocida");
            }
            sesion = autenticacion.validarToken(peticion.texto("token"), ip);
            if (!permitidos.contains(sesion.rol())) {
                throw new ExcepcionSeguridad("No tiene permiso para esta acción",
                        "el rol " + sesion.rol() + " intentó " + accion);
            }
            return enrutar(accion, sesion, peticion);
        } catch (ExcepcionValidacion e) {
            registrarRechazo(sesion, peticion, accion, BitacoraSeguridad.RECHAZO, e.getMessage(), ip);
            return Mensaje.error(e.getMessage());
        } catch (ExcepcionSeguridad e) {
            registrarRechazo(sesion, peticion, accion, BitacoraSeguridad.RECHAZO, e.getDetalleInterno(), ip);
            return Mensaje.error(e.getMessage());
        } catch (SQLException | RuntimeException e) {
            System.err.println("Error interno en " + accion + ": " + e.getClass().getName());
            registrarRechazo(sesion, peticion, accion, BitacoraSeguridad.FALLO,
                    "error interno " + e.getClass().getSimpleName(), ip);
            return Mensaje.error("Error interno del servidor");
        }
    }

    private Mensaje enrutar(String accion, Sesion sesion, Mensaje peticion) throws SQLException {
        switch (accion) {
            case "LOGOUT":
                return autenticacion.cerrarSesion(sesion);
            case "REGISTRAR_LLAVE":
                return autenticacion.registrarLlave(sesion, peticion);
            case "CREAR_ORDEN":
                return ordenes.crear(sesion, peticion);
            case "LISTAR_MIS_ORDENES":
                return ordenes.listarMias(sesion);
            case "LISTAR_PENDIENTES":
                return ordenes.listarPendientes(sesion);
            case "OBTENER_ORDEN":
                return ordenes.obtener(sesion, peticion);
            case "DECIDIR_ORDEN":
                return ordenes.decidir(sesion, peticion);
            case "LISTAR_BITACORA":
                return auditoria.listar(sesion, peticion);
            case "AUDITAR_BITACORA":
                return auditoria.auditar(sesion);
            default:
                throw new ExcepcionValidacion("Acción desconocida");
        }
    }

    private void registrarRechazo(Sesion sesion, Mensaje peticion, String accion, String resultado, String detalle,
                                  String ip) {
        Long idUsuario = sesion == null ? null : sesion.idUsuario();
        String usuario = sesion != null ? sesion.usuario().valor() : peticion.textoOpcional("usuario", "-");
        if (!USUARIO.matcher(usuario).matches()) {
            usuario = "-";
        }
        bitacora.registrarSinFallar(idUsuario, usuario, accion, resultado, detalle, ip);
    }
}
