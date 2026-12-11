package securevault.nucleo.servicio;

import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import securevault.comun.AccionPermitida;
import securevault.comun.CampoMensaje;
import securevault.comun.Mensaje;
import securevault.comun.RegistroOperacionesComun;
import securevault.comun.Rol;
import securevault.comun.ValidacionExcepcion;
import securevault.comun.ViolacionSeguridadExcepcion;
import securevault.nucleo.dominio.RegistroBitacora;
import securevault.nucleo.dominio.Sesion;
import securevault.nucleo.excepcion.OperacionExcepcion;

public final class DespachadorServicio {

    private static final Logger REGISTRADOR = Logger.getLogger(DespachadorServicio.class.getName());
    private static final Map<AccionPermitida, Set<Rol>> ROLES_POR_ACCION;
    private static final Set<AccionPermitida> ACCIONES_SIN_SESION =
            Collections.unmodifiableSet(EnumSet.of(AccionPermitida.SOLICITAR_CODIGO_ACCESO, AccionPermitida.LOGIN));
    private static final Pattern FORMATO_IP = Pattern.compile("^[0-9A-Fa-f:.]{2,45}$");
    private static final Pattern FORMATO_USUARIO = Pattern.compile("^[a-z][a-z0-9_]{3,29}$");
    private static final String IP_DESCONOCIDA = "desconocida";
    private static final String IP_INVALIDA = "invalida";
    private static final String ACCION_DESCONOCIDA = "DESCONOCIDA";
    private static final String SIN_PERMISO = "No tiene permiso para esta acción";
    private static final String ROL_NO_PERMITIDO = "el rol %s intentó %s";
    private static final String ACCION_RECHAZADA = "{0} | RECHAZO";
    private static final String ERROR_INTERNO = "Error interno del servidor";
    private static final String DETALLE_ERROR_INTERNO = "error interno ";
    private static final String MENSAJE_ACCION_DESCONOCIDA = "Acción desconocida";

    static {
        Map<AccionPermitida, Set<Rol>> rolesPorAccion = new EnumMap<>(AccionPermitida.class);
        rolesPorAccion.put(AccionPermitida.LOGOUT, EnumSet.allOf(Rol.class));
        rolesPorAccion.put(AccionPermitida.REGISTRAR_LLAVE, EnumSet.allOf(Rol.class));
        rolesPorAccion.put(AccionPermitida.CREAR_ORDEN, EnumSet.of(Rol.OPERADOR));
        rolesPorAccion.put(AccionPermitida.LISTAR_MIS_ORDENES, EnumSet.of(Rol.OPERADOR));
        rolesPorAccion.put(AccionPermitida.LISTAR_PENDIENTES, EnumSet.of(Rol.AUTORIZADOR));
        rolesPorAccion.put(AccionPermitida.OBTENER_ORDEN, EnumSet.of(Rol.AUTORIZADOR));
        rolesPorAccion.put(AccionPermitida.SOLICITAR_CODIGO_DECISION, EnumSet.of(Rol.AUTORIZADOR));
        rolesPorAccion.put(AccionPermitida.DECIDIR_ORDEN, EnumSet.of(Rol.AUTORIZADOR));
        rolesPorAccion.put(AccionPermitida.LISTAR_BITACORA, EnumSet.of(Rol.AUDITOR));
        rolesPorAccion.put(AccionPermitida.AUDITAR_BITACORA, EnumSet.of(Rol.AUDITOR));
        ROLES_POR_ACCION = Collections.unmodifiableMap(rolesPorAccion);
    }

    private final AutenticacionServicio autenticacionServicio;
    private final OrdenServicio ordenServicio;
    private final AuditoriaServicio auditoriaServicio;

    public DespachadorServicio(AutenticacionServicio autenticacionServicio, OrdenServicio ordenServicio,
            AuditoriaServicio auditoriaServicio) {
        this.autenticacionServicio = autenticacionServicio;
        this.ordenServicio = ordenServicio;
        this.auditoriaServicio = auditoriaServicio;
    }

    public Mensaje manejar(Mensaje peticion) {
        String ipOrigen = leerIpOrigen(peticion);
        String codigoAccion = ACCION_DESCONOCIDA;
        Sesion sesion = null;
        Mensaje respuesta;
        try {
            AccionPermitida accion = AccionPermitida.desdeCodigo(peticion.getTexto(CampoMensaje.ACCION));
            codigoAccion = accion.getCodigo();
            if (ACCIONES_SIN_SESION.contains(accion)) {
                respuesta = atenderSinSesion(accion, peticion, ipOrigen);
            } else {
                sesion = autenticacionServicio.validarToken(peticion.getTexto(CampoMensaje.TOKEN), ipOrigen);
                validarRol(accion, sesion);
                respuesta = enrutar(accion, sesion, peticion);
            }
            RegistroOperacionesComun.registrarRespuesta(REGISTRADOR, accion, respuesta);
        } catch (ValidacionExcepcion e) {
            registrarRechazo(construirRegistroRechazo(sesion, peticion, codigoAccion), e.getMessage());
            respuesta = Mensaje.error(e.getMessage());
        } catch (ViolacionSeguridadExcepcion e) {
            registrarRechazo(construirRegistroRechazo(sesion, peticion, codigoAccion), e.getDetalleInterno());
            respuesta = Mensaje.error(e.getMessage());
        } catch (OperacionExcepcion | RuntimeException e) {
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, codigoAccion, e);
            RegistroBitacora registro = construirRegistroRechazo(sesion, peticion, codigoAccion);
            registro.setResultado(RegistroBitacora.RESULTADO_FALLO);
            registro.setDetalle(DETALLE_ERROR_INTERNO + e.getClass().getSimpleName());
            auditoriaServicio.registrarRechazo(registro);
            respuesta = Mensaje.error(ERROR_INTERNO);
        }
        return respuesta;
    }

    public void registrarConexionRechazada(String detalle, String ipOrigen) {
        auditoriaServicio.registrarConexionRechazada(detalle, ipOrigen);
    }

    private Mensaje atenderSinSesion(AccionPermitida accion, Mensaje peticion, String ipOrigen)
            throws OperacionExcepcion {
        Mensaje respuesta;
        if (accion == AccionPermitida.LOGIN) {
            respuesta = autenticacionServicio.iniciarSesion(peticion, ipOrigen);
        } else {
            respuesta = autenticacionServicio.solicitarCodigoAcceso(peticion, ipOrigen);
        }
        return respuesta;
    }

    private Mensaje enrutar(AccionPermitida accion, Sesion sesion, Mensaje peticion) throws OperacionExcepcion {
        Mensaje respuesta;
        switch (accion) {
            case LOGOUT:
                respuesta = autenticacionServicio.cerrarSesion(sesion);
                break;
            case REGISTRAR_LLAVE:
                respuesta = autenticacionServicio.registrarLlavePublica(sesion, peticion);
                break;
            case CREAR_ORDEN:
                respuesta = ordenServicio.crearOrden(sesion, peticion);
                break;
            case LISTAR_MIS_ORDENES:
                respuesta = ordenServicio.listarMisOrdenes(sesion);
                break;
            case LISTAR_PENDIENTES:
                respuesta = ordenServicio.listarOrdenesPendientes();
                break;
            case OBTENER_ORDEN:
                respuesta = ordenServicio.getOrden(sesion, peticion);
                break;
            case SOLICITAR_CODIGO_DECISION:
                respuesta = autenticacionServicio.solicitarCodigoDecision(sesion);
                break;
            case DECIDIR_ORDEN:
                respuesta = ordenServicio.decidirOrden(sesion, peticion);
                break;
            case LISTAR_BITACORA:
                respuesta = auditoriaServicio.listarRegistros(sesion, peticion);
                break;
            case AUDITAR_BITACORA:
                respuesta = auditoriaServicio.auditarCadena(sesion);
                break;
            default:
                throw new ValidacionExcepcion(MENSAJE_ACCION_DESCONOCIDA);
        }
        return respuesta;
    }

    private void registrarRechazo(RegistroBitacora registro, String detalle) {
        REGISTRADOR.log(Level.WARNING, ACCION_RECHAZADA, registro.getAccion());
        registro.setDetalle(detalle);
        auditoriaServicio.registrarRechazo(registro);
    }

    private static void validarRol(AccionPermitida accion, Sesion sesion) {
        if (!ROLES_POR_ACCION.get(accion).contains(sesion.getRol())) {
            throw new ViolacionSeguridadExcepcion(SIN_PERMISO,
                    String.format(ROL_NO_PERMITIDO, sesion.getRol().getCodigo(), accion.getCodigo()));
        }
    }

    private static RegistroBitacora construirRegistroRechazo(Sesion sesion, Mensaje peticion, String codigoAccion) {
        RegistroBitacora registro = RegistroBitacora.paraAnonimo(codigoAccion, null, leerIpOrigen(peticion));
        String nombreUsuario;
        if (sesion == null) {
            nombreUsuario = peticion.getTextoOPredeterminado(CampoMensaje.USUARIO, RegistroBitacora.USUARIO_ANONIMO);
        } else {
            registro.setIdUsuario(sesion.getIdUsuario());
            nombreUsuario = sesion.getNombreUsuario().getValor();
        }
        if (FORMATO_USUARIO.matcher(nombreUsuario).matches()) {
            registro.setNombreUsuario(nombreUsuario);
        }
        return registro;
    }

    private static String leerIpOrigen(Mensaje peticion) {
        String ipOrigen = peticion.getTextoOPredeterminado(CampoMensaje.IP_CLIENTE, IP_DESCONOCIDA);
        return FORMATO_IP.matcher(ipOrigen).matches() ? ipOrigen : IP_INVALIDA;
    }
}
