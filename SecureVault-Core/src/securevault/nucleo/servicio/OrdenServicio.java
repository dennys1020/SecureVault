package securevault.nucleo.servicio;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

import securevault.comun.Beneficiario;
import securevault.comun.CampoMensaje;
import securevault.comun.CriptoComun;
import securevault.comun.DatosFirmaDecision;
import securevault.comun.DatosFirmaOrden;
import securevault.comun.DatosFirmadosComun;
import securevault.comun.Decision;
import securevault.comun.Descripcion;
import securevault.comun.DocumentoRespaldo;
import securevault.comun.FirmaRsaComun;
import securevault.comun.IdOrden;
import securevault.comun.MarcaTiempo;
import securevault.comun.Mensaje;
import securevault.comun.Monto;
import securevault.comun.NombreUsuario;
import securevault.comun.ValidacionExcepcion;
import securevault.comun.ViolacionSeguridadExcepcion;
import securevault.nucleo.dominio.DecisionOrden;
import securevault.nucleo.dominio.FirmaDigital;
import securevault.nucleo.dominio.LlavePublicaRsa;
import securevault.nucleo.dominio.OrdenAlmacenada;
import securevault.nucleo.dominio.RegistroBitacora;
import securevault.nucleo.dominio.SecretoDeUnSoloUso;
import securevault.nucleo.dominio.Sesion;
import securevault.nucleo.dominio.UsuarioRegistrado;
import securevault.nucleo.excepcion.OperacionExcepcion;
import securevault.nucleo.excepcion.RegistroDuplicadoExcepcion;
import securevault.nucleo.repositorio.BitacoraSeguridadRepositorio;
import securevault.nucleo.repositorio.OrdenRepositorio;
import securevault.nucleo.repositorio.RegistroRepositorios;
import securevault.nucleo.repositorio.UsuarioRepositorio;
import securevault.nucleo.seguridad.CifradoEnReposo;

public final class OrdenServicio {

    private static final String COLUMNA_BENEFICIARIO = "beneficiario";
    private static final String COLUMNA_DESCRIPCION = "descripcion";
    private static final String COLUMNA_DOCUMENTO = "documento";
    private static final String ACCION_CREAR_ORDEN = "CREAR_ORDEN";
    private static final String ACCION_OBTENER_ORDEN = "CONSULTAR_ORDEN";
    private static final String ACCION_DECIDIR_ORDEN = "DECIDIR_ORDEN";
    private static final String VACIO = "";
    private static final String FIRMA_INVALIDA = "Firma digital inválida";
    private static final String FIRMA_ORDEN_NO_COINCIDE = "la firma SHA256withRSA de la orden no coincide";
    private static final String FIRMA_DECISION_NO_COINCIDE = "la firma SHA256withRSA de la decisión no coincide";
    private static final String ORDEN_YA_REGISTRADA = "La orden ya fue registrada";
    private static final String REPETICION_FIRMA = "reenvío de una firma ya usada (replay)";
    private static final String DETALLE_ORDEN_CREADA = "orden %d firmada; documento sha256 %s";
    private static final String DETALLE_ORDEN_REVISADA = "orden %d; firma del solicitante %s";
    private static final String TEXTO_VALIDO = "válida";
    private static final String TEXTO_INVALIDO = "INVÁLIDA";
    private static final String AUTOAPROBACION = "Segregación de funciones: no puede autorizar su propia orden";
    private static final String INTENTO_AUTOAPROBACION = "intento de autoaprobar la orden ";
    private static final String ORDEN_YA_RESUELTA = "La orden ya fue resuelta";
    private static final String ORDEN_ALTERADA = "La firma del solicitante no es válida: la orden fue alterada";
    private static final String FIRMA_SOLICITANTE_INVALIDA = "firma del solicitante inválida en la orden ";
    private static final String DETALLE_ORDEN_DECIDIDA = "orden %d %s con MFA y firma digital";
    private static final String ORDEN_NO_ENCONTRADA = "La orden no existe";
    private static final String LLAVE_PUBLICA_FALTANTE = "Primero registre su llave pública";

    private final OrdenRepositorio ordenRepositorio;
    private final UsuarioRepositorio usuarioRepositorio;
    private final BitacoraSeguridadRepositorio bitacoraSeguridadRepositorio;
    private final CifradoEnReposo cifradoEnReposo;
    private final AutenticacionServicio autenticacionServicio;

    public OrdenServicio(RegistroRepositorios registroRepositorios, CifradoEnReposo cifradoEnReposo,
            AutenticacionServicio autenticacionServicio) {
        this.ordenRepositorio = registroRepositorios.getOrdenRepositorio();
        this.usuarioRepositorio = registroRepositorios.getUsuarioRepositorio();
        this.bitacoraSeguridadRepositorio = registroRepositorios.getBitacoraSeguridadRepositorio();
        this.cifradoEnReposo = cifradoEnReposo;
        this.autenticacionServicio = autenticacionServicio;
    }

    public Mensaje crearOrden(Sesion sesion, Mensaje peticion) throws OperacionExcepcion {
        DatosFirmaOrden ordenFirmada = leerOrdenFirmada(sesion, peticion);
        DocumentoRespaldo documento = new DocumentoRespaldo(peticion.getBytes(CampoMensaje.DOCUMENTO));
        FirmaDigital firma = new FirmaDigital(peticion.getTexto(CampoMensaje.FIRMA));
        ordenFirmada.setHashDocumento(documento.getSha256Hex());
        LlavePublicaRsa llavePublica = getLlavePublica(sesion);
        byte[] datosFirmados = DatosFirmadosComun.paraOrden(ordenFirmada);
        if (!FirmaRsaComun.verificar(llavePublica.getLlavePublica(), datosFirmados, firma.getBytes())) {
            throw new ViolacionSeguridadExcepcion(FIRMA_INVALIDA, FIRMA_ORDEN_NO_COINCIDE);
        }
        OrdenAlmacenada orden = construirOrdenAlmacenada(sesion, ordenFirmada, firma);
        orden.setDocumentoCifrado(cifradoEnReposo.cifrar(COLUMNA_DOCUMENTO, documento.getContenido()));
        long idOrden;
        try {
            idOrden = ordenRepositorio.insertarOrden(orden);
        } catch (RegistroDuplicadoExcepcion e) {
            throw new ViolacionSeguridadExcepcion(ORDEN_YA_REGISTRADA, REPETICION_FIRMA);
        }
        bitacoraSeguridadRepositorio.registrarEvento(RegistroBitacora.paraSesion(sesion, ACCION_CREAR_ORDEN,
                String.format(Locale.ROOT, DETALLE_ORDEN_CREADA, idOrden, documento.getSha256Hex())));
        return Mensaje.correcto().poner(CampoMensaje.ID_ORDEN, idOrden);
    }

    public Mensaje listarMisOrdenes(Sesion sesion) throws OperacionExcepcion {
        return construirListaOrdenes(ordenRepositorio.buscarPorSolicitante(sesion.getIdUsuario()));
    }

    public Mensaje listarOrdenesPendientes() throws OperacionExcepcion {
        return construirListaOrdenes(ordenRepositorio.buscarOrdenesPendientes());
    }

    public Mensaje getOrden(Sesion sesion, Mensaje peticion) throws OperacionExcepcion {
        IdOrden idOrden = new IdOrden(peticion.getTexto(CampoMensaje.ID_ORDEN));
        OrdenAlmacenada orden = buscarOrdenExistente(idOrden);
        String beneficiario = cifradoEnReposo.descifrarTexto(COLUMNA_BENEFICIARIO, orden.getBeneficiarioCifrado());
        String descripcion = cifradoEnReposo.descifrarTexto(COLUMNA_DESCRIPCION, orden.getDescripcionCifrada());
        byte[] documento = cifradoEnReposo.descifrar(COLUMNA_DOCUMENTO, orden.getDocumentoCifrado());
        boolean esDocumentoIntegro = CriptoComun.sha256Hex(documento).equals(orden.getHashDocumento());
        boolean esFirmaValida = esDocumentoIntegro && esFirmaSolicitanteValida(orden, beneficiario, descripcion);
        String textoFirma = esFirmaValida ? TEXTO_VALIDO : TEXTO_INVALIDO;
        bitacoraSeguridadRepositorio.registrarEvento(RegistroBitacora.paraSesion(sesion, ACCION_OBTENER_ORDEN,
                String.format(Locale.ROOT, DETALLE_ORDEN_REVISADA, idOrden.getValor(), textoFirma)));
        String llaveSolicitante = orden.getLlavePublicaSolicitante() == null ? VACIO
                : orden.getLlavePublicaSolicitante();
        return Mensaje.correcto()
                .poner(CampoMensaje.ID, orden.getId())
                .poner(CampoMensaje.SOLICITANTE, orden.getSolicitante())
                .poner(CampoMensaje.MONTO, orden.getMonto().toPlainString())
                .poner(CampoMensaje.BENEFICIARIO, beneficiario)
                .poner(CampoMensaje.DESCRIPCION, descripcion)
                .ponerBytes(CampoMensaje.DOCUMENTO, documento)
                .poner(CampoMensaje.HASH_DOCUMENTO, orden.getHashDocumento())
                .poner(CampoMensaje.MARCA_TIEMPO, orden.getMarcaTiempo())
                .poner(CampoMensaje.FIRMA, orden.getFirmaSolicitante())
                .poner(CampoMensaje.LLAVE_PUBLICA_SOLICITANTE, llaveSolicitante)
                .poner(CampoMensaje.ESTADO_ORDEN, orden.getEstado())
                .poner(CampoMensaje.CREADA_EN, orden.getCreadaEn())
                .poner(CampoMensaje.ES_FIRMA_VALIDA, CampoMensaje.desdeBooleano(esFirmaValida));
    }

    public Mensaje decidirOrden(Sesion sesion, Mensaje peticion) throws OperacionExcepcion {
        DatosFirmaDecision decisionFirmada = leerDecisionFirmada(sesion, peticion);
        FirmaDigital firma = new FirmaDigital(peticion.getTexto(CampoMensaje.FIRMA));
        try (SecretoDeUnSoloUso codigo = SecretoDeUnSoloUso.dePin(peticion.getSecreto(CampoMensaje.PIN))) {
            autenticacionServicio.verificarCodigoDecision(sesion, codigo);
        }
        OrdenAlmacenada orden = buscarOrdenDecidible(sesion, decisionFirmada.getIdOrden());
        decisionFirmada.setHuellaFirmaSolicitante(
                CriptoComun.sha256Hex(CriptoComun.desdeBase64(orden.getFirmaSolicitante())));
        byte[] datosFirmados = DatosFirmadosComun.paraDecision(decisionFirmada);
        if (!FirmaRsaComun.verificar(getLlavePublica(sesion).getLlavePublica(), datosFirmados, firma.getBytes())) {
            throw new ViolacionSeguridadExcepcion(FIRMA_INVALIDA, FIRMA_DECISION_NO_COINCIDE);
        }
        DecisionOrden decision = new DecisionOrden();
        decision.setIdOrden(decisionFirmada.getIdOrden().getValor());
        decision.setIdAutorizador(sesion.getIdUsuario());
        decision.setDecision(decisionFirmada.getDecision());
        decision.setMarcaTiempo(decisionFirmada.getMarcaTiempo().getMilisegundos());
        decision.setFirma(firma.aBase64());
        if (!ordenRepositorio.registrarDecision(decision)) {
            throw new ValidacionExcepcion(ORDEN_YA_RESUELTA);
        }
        String codigoDecision = decisionFirmada.getDecision().getCodigo();
        bitacoraSeguridadRepositorio.registrarEvento(RegistroBitacora.paraSesion(sesion, ACCION_DECIDIR_ORDEN,
                String.format(Locale.ROOT, DETALLE_ORDEN_DECIDIDA, decision.getIdOrden(), codigoDecision)));
        return Mensaje.correcto().poner(CampoMensaje.ID_ORDEN, decision.getIdOrden())
                .poner(CampoMensaje.ESTADO_ORDEN, codigoDecision);
    }

    private DatosFirmaOrden leerOrdenFirmada(Sesion sesion, Mensaje peticion) {
        DatosFirmaOrden ordenFirmada = new DatosFirmaOrden();
        ordenFirmada.setSolicitante(sesion.getNombreUsuario());
        ordenFirmada.setMonto(new Monto(peticion.getTexto(CampoMensaje.MONTO)));
        ordenFirmada.setBeneficiario(new Beneficiario(peticion.getTexto(CampoMensaje.BENEFICIARIO)));
        ordenFirmada.setDescripcion(new Descripcion(peticion.getTexto(CampoMensaje.DESCRIPCION)));
        ordenFirmada.setMarcaTiempo(MarcaTiempo.desdeTextoReciente(peticion.getTexto(CampoMensaje.MARCA_TIEMPO),
                System.currentTimeMillis()));
        return ordenFirmada;
    }

    private DatosFirmaDecision leerDecisionFirmada(Sesion sesion, Mensaje peticion) {
        DatosFirmaDecision decisionFirmada = new DatosFirmaDecision();
        decisionFirmada.setIdOrden(new IdOrden(peticion.getTexto(CampoMensaje.ID_ORDEN)));
        decisionFirmada.setDecision(Decision.desdeCodigo(peticion.getTexto(CampoMensaje.DECISION)));
        decisionFirmada.setAutorizador(sesion.getNombreUsuario());
        decisionFirmada.setMarcaTiempo(MarcaTiempo.desdeTextoReciente(peticion.getTexto(CampoMensaje.MARCA_TIEMPO),
                System.currentTimeMillis()));
        return decisionFirmada;
    }

    private OrdenAlmacenada construirOrdenAlmacenada(Sesion sesion, DatosFirmaOrden ordenFirmada,
            FirmaDigital firma) {
        OrdenAlmacenada orden = new OrdenAlmacenada();
        orden.setIdSolicitante(sesion.getIdUsuario());
        orden.setMonto(ordenFirmada.getMonto().getValor());
        orden.setBeneficiarioCifrado(cifradoEnReposo.cifrarTexto(COLUMNA_BENEFICIARIO,
                ordenFirmada.getBeneficiario().getValor()));
        orden.setDescripcionCifrada(cifradoEnReposo.cifrarTexto(COLUMNA_DESCRIPCION,
                ordenFirmada.getDescripcion().getValor()));
        orden.setHashDocumento(ordenFirmada.getHashDocumento());
        orden.setMarcaTiempo(ordenFirmada.getMarcaTiempo().getMilisegundos());
        orden.setFirmaSolicitante(firma.aBase64());
        orden.setHuellaFirma(CriptoComun.sha256Hex(firma.getBytes()));
        return orden;
    }

    private OrdenAlmacenada buscarOrdenDecidible(Sesion sesion, IdOrden idOrden) throws OperacionExcepcion {
        OrdenAlmacenada orden = buscarOrdenExistente(idOrden);
        if (orden.getIdSolicitante() == sesion.getIdUsuario()) {
            throw new ViolacionSeguridadExcepcion(AUTOAPROBACION, INTENTO_AUTOAPROBACION + idOrden.getValor());
        }
        if (!CampoMensaje.ESTADO_PENDIENTE.equals(orden.getEstado())) {
            throw new ValidacionExcepcion(ORDEN_YA_RESUELTA);
        }
        String beneficiario = cifradoEnReposo.descifrarTexto(COLUMNA_BENEFICIARIO, orden.getBeneficiarioCifrado());
        String descripcion = cifradoEnReposo.descifrarTexto(COLUMNA_DESCRIPCION, orden.getDescripcionCifrada());
        if (!esFirmaSolicitanteValida(orden, beneficiario, descripcion)) {
            throw new ViolacionSeguridadExcepcion(ORDEN_ALTERADA, FIRMA_SOLICITANTE_INVALIDA + idOrden.getValor());
        }
        return orden;
    }

    private Mensaje construirListaOrdenes(List<OrdenAlmacenada> ordenes) {
        Mensaje respuesta = Mensaje.correcto().poner(CampoMensaje.TOTAL, ordenes.size());
        for (int i = 0; i < ordenes.size(); i++) {
            OrdenAlmacenada orden = ordenes.get(i);
            String autorizador = orden.getAutorizador() == null ? VACIO : orden.getAutorizador();
            String decididaEn = orden.getDecididaEn() == null ? VACIO : orden.getDecididaEn();
            respuesta.poner(campoOrden(i, CampoMensaje.ID), orden.getId())
                    .poner(campoOrden(i, CampoMensaje.SOLICITANTE), orden.getSolicitante())
                    .poner(campoOrden(i, CampoMensaje.MONTO), orden.getMonto().toPlainString())
                    .poner(campoOrden(i, CampoMensaje.BENEFICIARIO),
                            cifradoEnReposo.descifrarTexto(COLUMNA_BENEFICIARIO, orden.getBeneficiarioCifrado()))
                    .poner(campoOrden(i, CampoMensaje.DESCRIPCION),
                            cifradoEnReposo.descifrarTexto(COLUMNA_DESCRIPCION, orden.getDescripcionCifrada()))
                    .poner(campoOrden(i, CampoMensaje.ESTADO), orden.getEstado())
                    .poner(campoOrden(i, CampoMensaje.AUTORIZADOR), autorizador)
                    .poner(campoOrden(i, CampoMensaje.CREADA_EN), orden.getCreadaEn())
                    .poner(campoOrden(i, CampoMensaje.DECIDIDA_EN), decididaEn);
        }
        return respuesta;
    }

    private OrdenAlmacenada buscarOrdenExistente(IdOrden idOrden) throws OperacionExcepcion {
        Optional<OrdenAlmacenada> ordenEncontrada = ordenRepositorio.buscarOrdenCompleta(idOrden.getValor());
        if (!ordenEncontrada.isPresent()) {
            throw new ValidacionExcepcion(ORDEN_NO_ENCONTRADA);
        }
        return ordenEncontrada.get();
    }

    private LlavePublicaRsa getLlavePublica(Sesion sesion) throws OperacionExcepcion {
        Optional<UsuarioRegistrado> usuarioEncontrado = usuarioRepositorio.buscarPorId(sesion.getIdUsuario());
        if (!usuarioEncontrado.isPresent() || !usuarioEncontrado.get().tieneLlavePublica()) {
            throw new ValidacionExcepcion(LLAVE_PUBLICA_FALTANTE);
        }
        return new LlavePublicaRsa(usuarioEncontrado.get().getLlavePublica());
    }

    private static boolean esFirmaSolicitanteValida(OrdenAlmacenada orden, String beneficiario, String descripcion) {
        boolean esValido = false;
        try {
            if (orden.getLlavePublicaSolicitante() != null) {
                DatosFirmaOrden ordenFirmada = new DatosFirmaOrden();
                ordenFirmada.setSolicitante(new NombreUsuario(orden.getSolicitante()));
                ordenFirmada.setMonto(Monto.desdeBaseDatos(orden.getMonto()));
                ordenFirmada.setBeneficiario(new Beneficiario(beneficiario));
                ordenFirmada.setDescripcion(new Descripcion(descripcion));
                ordenFirmada.setHashDocumento(orden.getHashDocumento());
                ordenFirmada.setMarcaTiempo(MarcaTiempo.desdeMilisegundosAlmacenados(orden.getMarcaTiempo()));
                LlavePublicaRsa llaveSolicitante = new LlavePublicaRsa(orden.getLlavePublicaSolicitante());
                esValido = FirmaRsaComun.verificar(llaveSolicitante.getLlavePublica(),
                        DatosFirmadosComun.paraOrden(ordenFirmada),
                        CriptoComun.desdeBase64(orden.getFirmaSolicitante()));
            }
        } catch (ValidacionExcepcion | ViolacionSeguridadExcepcion | ArithmeticException e) {
            esValido = false;
        }
        return esValido;
    }

    private static String campoOrden(int indice, String campo) {
        return CampoMensaje.indexado(CampoMensaje.PREFIJO_ORDEN, indice, campo);
    }
}
