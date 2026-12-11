package securevault.nucleo.servicio;

import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

import securevault.comun.CampoMensaje;
import securevault.comun.Mensaje;
import securevault.comun.ValidacionExcepcion;
import securevault.nucleo.dominio.RegistroBitacora;
import securevault.nucleo.dominio.ResultadoAuditoria;
import securevault.nucleo.dominio.Sesion;
import securevault.nucleo.excepcion.OperacionExcepcion;
import securevault.nucleo.repositorio.BitacoraSeguridadRepositorio;

public final class AuditoriaServicio {

    private static final Logger REGISTRADOR = Logger.getLogger(AuditoriaServicio.class.getName());
    private static final int LIMITE_PREDETERMINADO = 100;
    private static final int LIMITE_MINIMO = 1;
    private static final int LIMITE_MAXIMO = 500;
    private static final String ACCION_LEER_BITACORA = "CONSULTAR_BITACORA";
    private static final String ACCION_AUDITAR_BITACORA = "AUDITAR_BITACORA";
    private static final String ACCION_INICIO_SERVIDOR = "INICIO_SERVIDOR";
    private static final String ACCION_CONEXION_RECHAZADA = "CONEXION_RECHAZADA";
    private static final String SERVIDOR_INICIADO = "servidor iniciado";
    private static final String DETALLE_REGISTROS = "%d registros";
    private static final String DETALLE_INTEGRA = "cadena íntegra, %d registros";
    private static final String DETALLE_ROTA = "RUPTURA en el registro %d: %s";
    private static final String ALERTA_ALTERACION = "ALERTA DE TAMPERING: la cadena SHA-256 se rompe en el registro #";
    private static final String LIMITE_INVALIDO = "El límite debe estar entre 1 y 500";
    private static final String BITACORA_INTEGRA = "Bitácora íntegra ({0} registros)";
    private static final String BITACORA_ALTERADA = "ALERTA: la bitácora está alterada desde el registro #{0}";

    private final BitacoraSeguridadRepositorio bitacoraSeguridadRepositorio;

    public AuditoriaServicio(BitacoraSeguridadRepositorio bitacoraSeguridadRepositorio) {
        this.bitacoraSeguridadRepositorio = bitacoraSeguridadRepositorio;
    }

    public Mensaje listarRegistros(Sesion sesion, Mensaje peticion) throws OperacionExcepcion {
        String limiteSolicitado = peticion.getTextoOPredeterminado(CampoMensaje.LIMITE,
                Integer.toString(LIMITE_PREDETERMINADO));
        int limite = interpretarLimite(limiteSolicitado);
        List<RegistroBitacora> registros = bitacoraSeguridadRepositorio.buscarUltimosRegistros(limite);
        bitacoraSeguridadRepositorio.registrarEvento(RegistroBitacora.paraSesion(sesion, ACCION_LEER_BITACORA,
                String.format(DETALLE_REGISTROS, registros.size())));
        Mensaje respuesta = Mensaje.correcto().poner(CampoMensaje.TOTAL, registros.size());
        for (int i = 0; i < registros.size(); i++) {
            RegistroBitacora registro = registros.get(i);
            respuesta.poner(campoRegistro(i, CampoMensaje.ID), registro.getId())
                    .poner(campoRegistro(i, CampoMensaje.FECHA), registro.getFecha())
                    .poner(campoRegistro(i, CampoMensaje.USUARIO), registro.getNombreUsuario())
                    .poner(campoRegistro(i, CampoMensaje.ACCION), registro.getAccion())
                    .poner(campoRegistro(i, CampoMensaje.RESULTADO), registro.getResultado())
                    .poner(campoRegistro(i, CampoMensaje.DETALLE), registro.getDetalle())
                    .poner(campoRegistro(i, CampoMensaje.IP), registro.getIpOrigen())
                    .poner(campoRegistro(i, CampoMensaje.HASH_ANTERIOR), registro.getHashAnterior())
                    .poner(campoRegistro(i, CampoMensaje.HASH_ACTUAL), registro.getHashActual());
        }
        return respuesta;
    }

    public Mensaje auditarCadena(Sesion sesion) throws OperacionExcepcion {
        ResultadoAuditoria resultadoAuditoria = bitacoraSeguridadRepositorio.verificarCadena();
        String detalle = resultadoAuditoria.esIntegra()
                ? String.format(DETALLE_INTEGRA, resultadoAuditoria.getRegistrosRevisados())
                : String.format(DETALLE_ROTA, resultadoAuditoria.getIdRegistroRoto(), resultadoAuditoria.getMotivo());
        RegistroBitacora registro = RegistroBitacora.paraSesion(sesion, ACCION_AUDITAR_BITACORA, detalle);
        if (!resultadoAuditoria.esIntegra()) {
            registro.setResultado(RegistroBitacora.RESULTADO_ALERTA);
        }
        bitacoraSeguridadRepositorio.registrarEvento(registro);
        Mensaje respuesta = Mensaje.correcto()
                .poner(CampoMensaje.ES_INTEGRA, CampoMensaje.desdeBooleano(resultadoAuditoria.esIntegra()))
                .poner(CampoMensaje.REGISTROS_REVISADOS, resultadoAuditoria.getRegistrosRevisados())
                .poner(CampoMensaje.MOTIVO, resultadoAuditoria.getMotivo());
        if (!resultadoAuditoria.esIntegra()) {
            respuesta.poner(CampoMensaje.ID_REGISTRO_ROTO, resultadoAuditoria.getIdRegistroRoto())
                    .poner(CampoMensaje.ALERTA, ALERTA_ALTERACION + resultadoAuditoria.getIdRegistroRoto());
        }
        return respuesta;
    }

    public void registrarInicioServidor(String hostServidor) throws OperacionExcepcion {
        ResultadoAuditoria resultadoAuditoria = bitacoraSeguridadRepositorio.verificarCadena();
        if (resultadoAuditoria.esIntegra()) {
            REGISTRADOR.log(Level.INFO, BITACORA_INTEGRA, Long.toString(resultadoAuditoria.getRegistrosRevisados()));
        } else {
            REGISTRADOR.log(Level.WARNING, BITACORA_ALTERADA, Long.toString(resultadoAuditoria.getIdRegistroRoto()));
        }
        RegistroBitacora registro =
                RegistroBitacora.paraAnonimo(ACCION_INICIO_SERVIDOR, SERVIDOR_INICIADO, hostServidor);
        registro.setNombreUsuario(RegistroBitacora.USUARIO_SISTEMA);
        registro.setResultado(RegistroBitacora.RESULTADO_EXITO);
        bitacoraSeguridadRepositorio.registrarEvento(registro);
    }

    public void registrarConexionRechazada(String detalle, String ipOrigen) {
        bitacoraSeguridadRepositorio.registrarEventoSeguro(
                RegistroBitacora.paraAnonimo(ACCION_CONEXION_RECHAZADA, detalle, ipOrigen));
    }

    public void registrarRechazo(RegistroBitacora registro) {
        bitacoraSeguridadRepositorio.registrarEventoSeguro(registro);
    }

    private static int interpretarLimite(String texto) {
        int limite;
        try {
            limite = Integer.parseInt(texto);
        } catch (NumberFormatException e) {
            throw new ValidacionExcepcion(LIMITE_INVALIDO);
        }
        if (limite < LIMITE_MINIMO || limite > LIMITE_MAXIMO) {
            throw new ValidacionExcepcion(LIMITE_INVALIDO);
        }
        return limite;
    }

    private static String campoRegistro(int indice, String campo) {
        return CampoMensaje.indexado(CampoMensaje.PREFIJO_REGISTRO_BITACORA, indice, campo);
    }
}
