package securevault.core.servicio;

import java.sql.SQLException;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import securevault.comun.AccionPermitida;
import securevault.comun.ExcepcionSeguridad;
import securevault.comun.ExcepcionValidacion;
import securevault.comun.Mensaje;
import securevault.comun.RegistroOperaciones;
import securevault.comun.Rol;
import securevault.core.datos.BitacoraSeguridad;

public final class Despachador {

    private static final Map<AccionPermitida, Set<Rol>> PERMISOS;
    private static final Pattern IP = Pattern.compile("^[0-9A-Fa-f:.]{2,45}$");
    private static final Pattern USUARIO = Pattern.compile("^[a-z][a-z0-9_]{3,29}$");

    static {
        Map<AccionPermitida, Set<Rol>> permisos = new EnumMap<>(AccionPermitida.class);
        permisos.put(AccionPermitida.LOGOUT, EnumSet.allOf(Rol.class));
        permisos.put(AccionPermitida.REGISTRAR_LLAVE, EnumSet.allOf(Rol.class));
        permisos.put(AccionPermitida.CREAR_ORDEN, EnumSet.of(Rol.OPERADOR));
        permisos.put(AccionPermitida.LISTAR_MIS_ORDENES, EnumSet.of(Rol.OPERADOR));
        permisos.put(AccionPermitida.LISTAR_PENDIENTES, EnumSet.of(Rol.AUTORIZADOR));
        permisos.put(AccionPermitida.OBTENER_ORDEN, EnumSet.of(Rol.AUTORIZADOR));
        permisos.put(AccionPermitida.DECIDIR_ORDEN, EnumSet.of(Rol.AUTORIZADOR));
        permisos.put(AccionPermitida.LISTAR_BITACORA, EnumSet.of(Rol.AUDITOR));
        permisos.put(AccionPermitida.AUDITAR_BITACORA, EnumSet.of(Rol.AUDITOR));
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
        String ip = peticion.textoOpcional(Mensaje.CAMPO_IP_CLIENTE, "desconocida");
        if (!IP.matcher(ip).matches()) {
            ip = "invalida";
        }
        String accion = "DESCONOCIDA";
        Sesion sesion = null;
        try {
            AccionPermitida solicitada = AccionPermitida.desdeNombre(peticion.texto(Mensaje.CAMPO_ACCION));
            accion = solicitada.name();
            if (solicitada == AccionPermitida.LOGIN) {
                Mensaje respuesta = autenticacion.iniciarSesion(peticion, ip);
                RegistroOperaciones.respuesta(solicitada, respuesta);
                return respuesta;
            }
            Set<Rol> permitidos = PERMISOS.get(solicitada);
            sesion = autenticacion.validarToken(peticion.texto("token"), ip);
            if (!permitidos.contains(sesion.rol())) {
                throw new ExcepcionSeguridad("No tiene permiso para esta acción",
                        "el rol " + sesion.rol() + " intentó " + accion);
            }
            Mensaje respuesta = enrutar(solicitada, sesion, peticion);
            RegistroOperaciones.respuesta(solicitada, respuesta);
            return respuesta;
        } catch (ExcepcionValidacion e) {
            RegistroOperaciones.aviso(accion, "RECHAZO");
            registrarRechazo(sesion, peticion, accion, BitacoraSeguridad.RECHAZO, e.getMessage(), ip);
            return Mensaje.error(e.getMessage());
        } catch (ExcepcionSeguridad e) {
            RegistroOperaciones.aviso(accion, "RECHAZO");
            registrarRechazo(sesion, peticion, accion, BitacoraSeguridad.RECHAZO, e.getDetalleInterno(), ip);
            return Mensaje.error(e.getMessage());
        } catch (SQLException | RuntimeException e) {
            RegistroOperaciones.error(accion, e);
            System.err.println("Error interno en " + accion + ": " + e.getClass().getName());
            registrarRechazo(sesion, peticion, accion, BitacoraSeguridad.FALLO,
                    "error interno " + e.getClass().getSimpleName(), ip);
            return Mensaje.error("Error interno del servidor");
        }
    }

    private Mensaje enrutar(AccionPermitida accion, Sesion sesion, Mensaje peticion) throws SQLException {
        switch (accion) {
            case LOGOUT:
                return autenticacion.cerrarSesion(sesion);
            case REGISTRAR_LLAVE:
                return autenticacion.registrarLlave(sesion, peticion);
            case CREAR_ORDEN:
                return ordenes.crear(sesion, peticion);
            case LISTAR_MIS_ORDENES:
                return ordenes.listarMias(sesion);
            case LISTAR_PENDIENTES:
                return ordenes.listarPendientes(sesion);
            case OBTENER_ORDEN:
                return ordenes.obtener(sesion, peticion);
            case DECIDIR_ORDEN:
                return ordenes.decidir(sesion, peticion);
            case LISTAR_BITACORA:
                return auditoria.listar(sesion, peticion);
            case AUDITAR_BITACORA:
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
