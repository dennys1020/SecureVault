package securevault.comun;

public final class CampoMensaje {

    public static final String ACCION = "accion";
    public static final String IP_CLIENTE = "ipCliente";
    public static final String ESTADO = "estado";
    public static final String MENSAJE = "mensaje";
    public static final String USUARIO = "usuario";
    public static final String CONTRASENA = "contrasena";
    /** Código de verificación de seis dígitos que el servidor envía por correo. */
    public static final String PIN = "pin";
    public static final String CORREO_DESTINO = "correoDestino";
    public static final String TOKEN = "token";
    public static final String ROL = "rol";
    public static final String EXPIRA = "expira";
    public static final String TIENE_LLAVE_REGISTRADA = "llaveRegistrada";
    public static final String LLAVE_PUBLICA = "llavePublica";
    public static final String LLAVE_PUBLICA_SOLICITANTE = "llavePublicaSolicitante";
    public static final String MONTO = "monto";
    public static final String BENEFICIARIO = "beneficiario";
    public static final String DESCRIPCION = "descripcion";
    public static final String DOCUMENTO = "documento";
    public static final String HASH_DOCUMENTO = "hashDocumento";
    public static final String MARCA_TIEMPO = "marcaTiempo";
    public static final String FIRMA = "firma";
    public static final String ES_FIRMA_VALIDA = "firmaValida";
    public static final String ID_ORDEN = "idOrden";
    public static final String DECISION = "decision";
    public static final String ESTADO_ORDEN = "estadoOrden";
    public static final String SOLICITANTE = "solicitante";
    public static final String CREADA_EN = "fechaCreacion";
    public static final String AUTORIZADOR = "autorizador";
    public static final String DECIDIDA_EN = "fechaDecision";
    public static final String TOTAL = "total";
    public static final String LIMITE = "limite";
    public static final String ID = "id";
    public static final String ALERTA = "alerta";
    public static final String MOTIVO = "motivo";
    public static final String ES_INTEGRA = "integra";
    public static final String REGISTROS_REVISADOS = "registrosRevisados";
    public static final String ID_REGISTRO_ROTO = "idRuptura";
    public static final String FECHA = "fecha";
    public static final String RESULTADO = "resultado";
    public static final String DETALLE = "detalle";
    public static final String IP = "ip";
    public static final String HASH_ANTERIOR = "hashAnterior";
    public static final String HASH_ACTUAL = "hashActual";
    public static final String PREFIJO_ORDEN = "orden.";
    public static final String PREFIJO_REGISTRO_BITACORA = "registro.";
    public static final String SEPARADOR_INDICE = ".";
    public static final String SI = "SI";
    public static final String NO = "NO";
    public static final String ESTADO_PENDIENTE = "PENDIENTE";

    private CampoMensaje() {
    }

    public static String indexado(String prefijo, int indice, String campo) {
        return prefijo + indice + SEPARADOR_INDICE + campo;
    }

    public static String desdeBooleano(boolean valor) {
        return valor ? SI : NO;
    }
}
