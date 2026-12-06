package securevault.core.servicio;

import securevault.core.datos.BitacoraSeguridad;
import securevault.core.datos.OrdenAlmacenada;
import securevault.core.datos.RepositorioOrdenes;
import securevault.core.datos.RepositorioUsuarios;
import securevault.core.datos.UsuarioRegistrado;
import securevault.core.dominio.Beneficiario;
import securevault.core.dominio.Decision;
import securevault.core.dominio.Descripcion;
import securevault.core.dominio.DocumentoRespaldo;
import securevault.core.dominio.ExcepcionValidacion;
import securevault.core.dominio.FirmaDigital;
import securevault.core.dominio.IdOrden;
import securevault.core.dominio.LlavePublicaRsa;
import securevault.core.dominio.MarcaTiempo;
import securevault.core.dominio.Monto;
import securevault.core.dominio.NombreUsuario;
import securevault.core.dominio.SecretoDeUnSoloUso;
import securevault.core.red.Mensaje;
import securevault.core.seguridad.CifradoEnReposo;
import securevault.core.seguridad.Cripto;
import securevault.core.seguridad.DatosFirmados;
import securevault.core.seguridad.ExcepcionSeguridad;
import securevault.core.seguridad.VerificadorFirmas;

import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.util.List;

/** Órdenes: alta firmada por el Operador, consulta y decisión firmada (con MFA) por el Autorizador. */
public final class ServicioOrdenes {

    private static final String COL_BENEFICIARIO = "beneficiario";
    private static final String COL_DESCRIPCION = "descripcion";
    private static final String COL_DOCUMENTO = "documento";

    private final RepositorioOrdenes ordenes;
    private final RepositorioUsuarios usuarios;
    private final CifradoEnReposo cifrado;
    private final ServicioAutenticacion autenticacion;
    private final BitacoraSeguridad bitacora;

    public ServicioOrdenes(RepositorioOrdenes ordenes, RepositorioUsuarios usuarios, CifradoEnReposo cifrado,
                           ServicioAutenticacion autenticacion, BitacoraSeguridad bitacora) {
        this.ordenes = ordenes;
        this.usuarios = usuarios;
        this.cifrado = cifrado;
        this.autenticacion = autenticacion;
        this.bitacora = bitacora;
    }

    /** CREAR_ORDEN: monto, beneficiario, descripcion, documento (bytes), marcaTiempo, firma. */
    public Mensaje crear(Sesion sesion, Mensaje peticion) throws SQLException {
        Monto monto = new Monto(peticion.texto("monto"));
        Beneficiario beneficiario = new Beneficiario(peticion.texto("beneficiario"));
        Descripcion descripcion = new Descripcion(peticion.texto("descripcion"));
        DocumentoRespaldo documento = new DocumentoRespaldo(peticion.bytes("documento"));
        MarcaTiempo marca = MarcaTiempo.reciente(peticion.texto("marcaTiempo"), System.currentTimeMillis());
        FirmaDigital firma = new FirmaDigital(peticion.texto("firma"));

        LlavePublicaRsa llave = llaveDe(sesion);
        byte[] datos = DatosFirmados.deOrden(sesion.usuario(), monto, beneficiario, descripcion,
                documento.hashHex(), marca);
        if (!VerificadorFirmas.verificar(llave.llave(), datos, firma.bytes())) {
            throw new ExcepcionSeguridad("Firma digital inválida", "la firma SHA256withRSA de la orden no coincide");
        }
        long idOrden;
        try {
            idOrden = ordenes.insertar(sesion.idUsuario(), monto,
                    cifrado.cifrarTexto(COL_BENEFICIARIO, beneficiario.valor()),
                    cifrado.cifrarTexto(COL_DESCRIPCION, descripcion.valor()),
                    cifrado.cifrar(COL_DOCUMENTO, documento.contenido()),
                    documento.hashHex(), marca.milisegundos(), firma.base64(), Cripto.sha256Hex(firma.bytes()));
        } catch (SQLIntegrityConstraintViolationException e) {
            throw new ExcepcionSeguridad("La orden ya fue registrada", "reenvío de una firma ya usada (replay)");
        }
        bitacora.registrar(sesion.idUsuario(), sesion.usuario().valor(), "CREAR_ORDEN", BitacoraSeguridad.EXITO,
                "orden " + idOrden + " firmada; documento sha256 " + documento.hashHex(), sesion.ip());
        return Mensaje.ok().poner("idOrden", idOrden);
    }

    /** LISTAR_MIS_ORDENES (Operador). */
    public Mensaje listarMias(Sesion sesion) throws SQLException {
        return listar(ordenes.listarPorSolicitante(sesion.idUsuario()));
    }

    /** LISTAR_PENDIENTES (Autorizador). */
    public Mensaje listarPendientes(Sesion sesion) throws SQLException {
        return listar(ordenes.listarPendientes());
    }

    /** OBTENER_ORDEN: idOrden. Devuelve todo lo necesario para que el Autorizador verifique la firma en su cliente. */
    public Mensaje obtener(Sesion sesion, Mensaje peticion) throws SQLException {
        IdOrden id = new IdOrden(peticion.texto("idOrden"));
        OrdenAlmacenada orden = existente(id);
        String beneficiario = cifrado.descifrarTexto(COL_BENEFICIARIO, orden.beneficiarioCifrado());
        String descripcion = cifrado.descifrarTexto(COL_DESCRIPCION, orden.descripcionCifrada());
        byte[] documento = cifrado.descifrar(COL_DOCUMENTO, orden.documentoCifrado());
        boolean documentoIntegro = Cripto.sha256Hex(documento).equals(orden.hashDocumento());
        boolean firmaValida = documentoIntegro && firmaSolicitanteValida(orden, beneficiario, descripcion);
        bitacora.registrar(sesion.idUsuario(), sesion.usuario().valor(), "CONSULTAR_ORDEN", BitacoraSeguridad.EXITO,
                "orden " + id.valor() + "; firma del solicitante " + (firmaValida ? "válida" : "INVÁLIDA"), sesion.ip());
        return Mensaje.ok()
                .poner("id", orden.id())
                .poner("solicitante", orden.solicitante())
                .poner("monto", orden.monto().toPlainString())
                .poner("beneficiario", beneficiario)
                .poner("descripcion", descripcion)
                .ponerBytes("documento", documento)
                .poner("hashDocumento", orden.hashDocumento())
                .poner("marcaTiempo", orden.marcaTiempo())
                .poner("firma", orden.firmaSolicitante())
                .poner("llavePublicaSolicitante", orden.llaveSolicitante() == null ? "" : orden.llaveSolicitante())
                .poner("estadoOrden", orden.estado())
                .poner("fechaCreacion", orden.fechaCreacion())
                .poner("firmaValida", firmaValida ? "SI" : "NO");
    }

    /** DECIDIR_ORDEN: idOrden, decision, pin, marcaTiempo, firma. */
    public Mensaje decidir(Sesion sesion, Mensaje peticion) throws SQLException {
        IdOrden id = new IdOrden(peticion.texto("idOrden"));
        Decision decision = Decision.desdeTexto(peticion.texto("decision"));
        MarcaTiempo marca = MarcaTiempo.reciente(peticion.texto("marcaTiempo"), System.currentTimeMillis());
        FirmaDigital firma = new FirmaDigital(peticion.texto("firma"));
        try (SecretoDeUnSoloUso pin = SecretoDeUnSoloUso.pin(peticion.secreto("pin"))) {
            autenticacion.verificarPin(sesion, pin);
        }

        OrdenAlmacenada orden = existente(id);
        if (orden.idSolicitante() == sesion.idUsuario()) {
            throw new ExcepcionSeguridad("Segregación de funciones: no puede autorizar su propia orden",
                    "intento de autoaprobar la orden " + id.valor());
        }
        if (!"PENDIENTE".equals(orden.estado())) {
            throw new ExcepcionValidacion("La orden ya fue resuelta");
        }
        String beneficiario = cifrado.descifrarTexto(COL_BENEFICIARIO, orden.beneficiarioCifrado());
        String descripcion = cifrado.descifrarTexto(COL_DESCRIPCION, orden.descripcionCifrada());
        if (!firmaSolicitanteValida(orden, beneficiario, descripcion)) {
            throw new ExcepcionSeguridad("La firma del solicitante no es válida: la orden fue alterada",
                    "firma del solicitante inválida en la orden " + id.valor());
        }
        String huellaFirmaSolicitante = Cripto.sha256Hex(Cripto.desdeB64(orden.firmaSolicitante()));
        byte[] datos = DatosFirmados.deDecision(id, decision, sesion.usuario(), huellaFirmaSolicitante, marca);
        if (!VerificadorFirmas.verificar(llaveDe(sesion).llave(), datos, firma.bytes())) {
            throw new ExcepcionSeguridad("Firma digital inválida", "la firma SHA256withRSA de la decisión no coincide");
        }
        if (ordenes.registrarDecision(id.valor(), sesion.idUsuario(), decision, marca.milisegundos(),
                firma.base64()) != 1) {
            throw new ExcepcionValidacion("La orden ya fue resuelta");
        }
        bitacora.registrar(sesion.idUsuario(), sesion.usuario().valor(), "DECIDIR_ORDEN", BitacoraSeguridad.EXITO,
                "orden " + id.valor() + " " + decision + " con MFA y firma digital", sesion.ip());
        return Mensaje.ok().poner("idOrden", id.valor()).poner("estadoOrden", decision.name());
    }

    private Mensaje listar(List<OrdenAlmacenada> lista) {
        Mensaje respuesta = Mensaje.ok().poner("total", lista.size());
        for (int i = 0; i < lista.size(); i++) {
            OrdenAlmacenada orden = lista.get(i);
            String prefijo = "orden." + i + ".";
            respuesta.poner(prefijo + "id", orden.id())
                    .poner(prefijo + "solicitante", orden.solicitante())
                    .poner(prefijo + "monto", orden.monto().toPlainString())
                    .poner(prefijo + "beneficiario", cifrado.descifrarTexto(COL_BENEFICIARIO, orden.beneficiarioCifrado()))
                    .poner(prefijo + "descripcion", cifrado.descifrarTexto(COL_DESCRIPCION, orden.descripcionCifrada()))
                    .poner(prefijo + "estado", orden.estado())
                    .poner(prefijo + "autorizador", orden.autorizador() == null ? "" : orden.autorizador())
                    .poner(prefijo + "fechaCreacion", orden.fechaCreacion())
                    .poner(prefijo + "fechaDecision", orden.fechaDecision() == null ? "" : orden.fechaDecision());
        }
        return respuesta;
    }

    private OrdenAlmacenada existente(IdOrden id) throws SQLException {
        OrdenAlmacenada orden = ordenes.obtenerCompleta(id.valor());
        if (orden == null) {
            throw new ExcepcionValidacion("La orden no existe");
        }
        return orden;
    }

    private LlavePublicaRsa llaveDe(Sesion sesion) throws SQLException {
        UsuarioRegistrado usuario = usuarios.buscarPorId(sesion.idUsuario());
        if (usuario == null || usuario.llavePublica() == null) {
            throw new ExcepcionValidacion("Primero registre su llave pública");
        }
        return new LlavePublicaRsa(usuario.llavePublica());
    }

    /** Recalcula la firma del Operador con los datos guardados: detecta cualquier cambio hecho en la BD. */
    private boolean firmaSolicitanteValida(OrdenAlmacenada orden, String beneficiario, String descripcion) {
        try {
            if (orden.llaveSolicitante() == null) {
                return false;
            }
            byte[] datos = DatosFirmados.deOrden(new NombreUsuario(orden.solicitante()),
                    Monto.desdeBaseDeDatos(orden.monto()), new Beneficiario(beneficiario), new Descripcion(descripcion),
                    orden.hashDocumento(), MarcaTiempo.almacenada(orden.marcaTiempo()));
            return VerificadorFirmas.verificar(new LlavePublicaRsa(orden.llaveSolicitante()).llave(), datos,
                    Cripto.desdeB64(orden.firmaSolicitante()));
        } catch (ExcepcionValidacion | ExcepcionSeguridad | ArithmeticException e) {
            return false;
        }
    }
}
