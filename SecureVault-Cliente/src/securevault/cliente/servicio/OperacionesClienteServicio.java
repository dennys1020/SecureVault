package securevault.cliente.servicio;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import securevault.cliente.dominio.BorradorOrden;
import securevault.cliente.dominio.CredencialesAlmacen;
import securevault.cliente.dominio.FilaVista;
import securevault.cliente.dominio.OrdenRevisada;
import securevault.cliente.dominio.SolicitudDecision;
import securevault.cliente.seguridad.AlmacenLlavesLocalServicio;
import securevault.comun.AccionPermitida;
import securevault.comun.Beneficiario;
import securevault.comun.CampoMensaje;
import securevault.comun.CriptoComun;
import securevault.comun.DatosFirmaDecision;
import securevault.comun.DatosFirmaOrden;
import securevault.comun.DatosFirmadosComun;
import securevault.comun.Descripcion;
import securevault.comun.DocumentoRespaldo;
import securevault.comun.FirmaRsaComun;
import securevault.comun.IdOrden;
import securevault.comun.MarcaTiempo;
import securevault.comun.Mensaje;
import securevault.comun.Monto;
import securevault.comun.NombreUsuario;
import securevault.comun.ValidacionExcepcion;

public final class OperacionesClienteServicio {

    private static final String ALGORITMO_LLAVE = "RSA";
    private static final String CORREO_REGISTRADO = "tu correo registrado";
    private static final String SIN_PREFIJO = "";
    private static final String PREFIJO_ID = "#";
    private static final String SEPARADOR_TITULO = " · ";
    private static final String SEPARADOR_ETIQUETA = ": ";
    private static final char SALTO_LINEA = '\n';
    private static final int SIGUIENTE_PAR = 2;
    private static final int SIGUIENTE_ELEMENTO = 1;
    private static final int SIN_BYTES = 0;
    private static final int FIN_DE_FLUJO = -1;
    private static final byte BYTE_CERO = 0;
    private static final String VALIDA = "Válida";
    private static final String INVALIDA = "Inválida";
    private static final String FIRMA_SOLICITANTE = "\nFirma del solicitante: ";
    private static final String CADENA_INTEGRA = "Cadena SHA-256 íntegra. ";
    private static final String REGISTROS_REVISADOS = "Registros revisados: ";
    private static final String ORDEN_NO_COINCIDE = "La orden recibida no coincide.";
    private static final String ORDEN_NO_DECIDIBLE = "La orden no admite una decisión.";
    private static final String TAMANO_RESPALDO_INVALIDO = "El respaldo debe medir entre 1 byte y 512 KB.";
    private static final String[] CAMPOS_LISTA_ORDENES = {
        "Solicitante", CampoMensaje.SOLICITANTE, "Monto", CampoMensaje.MONTO,
        "Beneficiario", CampoMensaje.BENEFICIARIO, "Descripción", CampoMensaje.DESCRIPCION,
        "Estado", CampoMensaje.ESTADO, "Creación", CampoMensaje.CREADA_EN,
        "Autorizador", CampoMensaje.AUTORIZADOR, "Fecha de decisión", CampoMensaje.DECIDIDA_EN
    };
    private static final String[] CAMPOS_ORDEN_REVISADA = {
        "Solicitante", CampoMensaje.SOLICITANTE, "Monto", CampoMensaje.MONTO,
        "Beneficiario", CampoMensaje.BENEFICIARIO, "Descripción", CampoMensaje.DESCRIPCION,
        "Estado", CampoMensaje.ESTADO_ORDEN, "Creación", CampoMensaje.CREADA_EN,
        "SHA-256 del respaldo", CampoMensaje.HASH_DOCUMENTO
    };
    private static final String[] CAMPOS_BITACORA = {
        "Fecha", CampoMensaje.FECHA, "Usuario", CampoMensaje.USUARIO, "Acción", CampoMensaje.ACCION,
        "Resultado", CampoMensaje.RESULTADO, "Detalle", CampoMensaje.DETALLE, "IP", CampoMensaje.IP,
        "Hash anterior", CampoMensaje.HASH_ANTERIOR, "Hash actual", CampoMensaje.HASH_ACTUAL
    };

    private final SesionCliente sesion;

    public OperacionesClienteServicio(SesionCliente sesion) {
        this.sesion = sesion;
    }

    public void registrarLlave(CredencialesAlmacen credenciales) throws IOException, GeneralSecurityException {
        PublicKey llavePublica = AlmacenLlavesLocalServicio.obtenerLlavePublica(credenciales);
        Mensaje peticion = new Mensaje()
                .poner(CampoMensaje.LLAVE_PUBLICA, CriptoComun.aBase64(llavePublica.getEncoded()));
        sesion.solicitar(AccionPermitida.REGISTRAR_LLAVE, peticion).limpiar();
        sesion.setLlaveRegistrada(true);
    }

    public void generarYRegistrarLlave(CredencialesAlmacen credenciales)
            throws IOException, GeneralSecurityException {
        try {
            AlmacenLlavesLocalServicio.generarAlmacen(credenciales, sesion.getNombreUsuario());
            registrarLlave(credenciales);
        } finally {
            credenciales.borrarContrasena();
        }
    }

    public String crearOrden(BorradorOrden borrador, CredencialesAlmacen credenciales)
            throws IOException, GeneralSecurityException {
        byte[] documento = null;
        try {
            Monto monto = new Monto(borrador.getMonto());
            documento = leerDocumento(borrador.getRutaRespaldo());
            long marcaTiempo = System.currentTimeMillis();
            DatosFirmaOrden datosFirma = new DatosFirmaOrden();
            datosFirma.setSolicitante(new NombreUsuario(sesion.getNombreUsuario()));
            datosFirma.setMonto(monto);
            datosFirma.setBeneficiario(new Beneficiario(borrador.getBeneficiario()));
            datosFirma.setDescripcion(new Descripcion(borrador.getDescripcion()));
            datosFirma.setHashDocumento(CriptoComun.sha256Hex(documento));
            datosFirma.setMarcaTiempo(MarcaTiempo.desdeMilisegundosAlmacenados(marcaTiempo));
            byte[] firma = AlmacenLlavesLocalServicio.firmar(credenciales, DatosFirmadosComun.paraOrden(datosFirma));
            Mensaje peticion = new Mensaje()
                    .poner(CampoMensaje.MONTO, monto.aTextoCanonico())
                    .poner(CampoMensaje.BENEFICIARIO, borrador.getBeneficiario())
                    .poner(CampoMensaje.DESCRIPCION, borrador.getDescripcion())
                    .ponerBytes(CampoMensaje.DOCUMENTO, documento)
                    .poner(CampoMensaje.MARCA_TIEMPO, marcaTiempo)
                    .poner(CampoMensaje.FIRMA, CriptoComun.aBase64(firma));
            Mensaje respuesta = sesion.solicitar(AccionPermitida.CREAR_ORDEN, peticion);
            try {
                return respuesta.getTexto(CampoMensaje.ID_ORDEN);
            } finally {
                respuesta.limpiar();
            }
        } finally {
            credenciales.borrarContrasena();
            if (documento != null) {
                Arrays.fill(documento, BYTE_CERO);
            }
        }
    }

    public List<FilaVista> listarOrdenes(boolean sonPendientes) throws IOException {
        AccionPermitida accion = sonPendientes ? AccionPermitida.LISTAR_PENDIENTES : AccionPermitida.LISTAR_MIS_ORDENES;
        Mensaje respuesta = sesion.solicitar(accion, new Mensaje());
        try {
            List<FilaVista> filas = new ArrayList<>();
            int total = Integer.parseInt(respuesta.getTexto(CampoMensaje.TOTAL));
            for (int i = 0; i < total; i++) {
                String prefijo = CampoMensaje.indexado(CampoMensaje.PREFIJO_ORDEN, i, SIN_PREFIJO);
                String titulo = respuesta.getTexto(prefijo + CampoMensaje.ESTADO) + SEPARADOR_TITULO
                        + respuesta.getTexto(prefijo + CampoMensaje.BENEFICIARIO);
                filas.add(crearFila(respuesta, prefijo, titulo, CAMPOS_LISTA_ORDENES));
            }
            return filas;
        } finally {
            respuesta.limpiar();
        }
    }

    public OrdenRevisada revisarOrden(String idOrden) throws IOException, GeneralSecurityException {
        Mensaje respuesta = sesion.solicitar(AccionPermitida.OBTENER_ORDEN,
                new Mensaje().poner(CampoMensaje.ID_ORDEN, idOrden));
        try {
            if (!idOrden.equals(respuesta.getTexto(CampoMensaje.ID))) {
                throw new ValidacionExcepcion(ORDEN_NO_COINCIDE);
            }
            byte[] firma = CriptoComun.desdeBase64(respuesta.getTexto(CampoMensaje.FIRMA));
            boolean esFirmaValida = CampoMensaje.SI.equals(respuesta.getTexto(CampoMensaje.ES_FIRMA_VALIDA))
                    && esFirmaSolicitanteValida(respuesta, firma);
            boolean esPendiente = CampoMensaje.ESTADO_PENDIENTE.equals(respuesta.getTexto(CampoMensaje.ESTADO_ORDEN));
            boolean esPropia = sesion.getNombreUsuario().equals(respuesta.getTexto(CampoMensaje.SOLICITANTE));
            OrdenRevisada orden = new OrdenRevisada();
            orden.setId(idOrden);
            orden.setDetalle(describir(respuesta, SIN_PREFIJO, CAMPOS_ORDEN_REVISADA) + FIRMA_SOLICITANTE
                    + (esFirmaValida ? VALIDA : INVALIDA));
            orden.setDecidible(esFirmaValida && esPendiente && !esPropia);
            orden.setHuellaFirma(CriptoComun.sha256Hex(firma));
            return orden;
        } finally {
            respuesta.limpiar();
        }
    }

    /** Pide al servidor que envíe al correo del autorizador el código para aprobar o rechazar. */
    public String solicitarCodigoDecision() throws IOException {
        Mensaje respuesta = sesion.solicitar(AccionPermitida.SOLICITAR_CODIGO_DECISION, new Mensaje());
        try {
            return respuesta.getTextoOPredeterminado(CampoMensaje.CORREO_DESTINO, CORREO_REGISTRADO);
        } finally {
            respuesta.limpiar();
        }
    }

    public String decidir(SolicitudDecision solicitud, CredencialesAlmacen credenciales)
            throws IOException, GeneralSecurityException {
        Mensaje peticion = new Mensaje();
        try {
            OrdenRevisada orden = solicitud.getOrden();
            if (!orden.esDecidible()) {
                throw new ValidacionExcepcion(ORDEN_NO_DECIDIBLE);
            }
            long marcaTiempo = System.currentTimeMillis();
            DatosFirmaDecision datosFirma = new DatosFirmaDecision();
            datosFirma.setIdOrden(new IdOrden(orden.getId()));
            datosFirma.setDecision(solicitud.getDecision());
            datosFirma.setAutorizador(new NombreUsuario(sesion.getNombreUsuario()));
            datosFirma.setHuellaFirmaSolicitante(orden.getHuellaFirma());
            datosFirma.setMarcaTiempo(MarcaTiempo.desdeMilisegundosAlmacenados(marcaTiempo));
            byte[] firma = AlmacenLlavesLocalServicio.firmar(credenciales,
                    DatosFirmadosComun.paraDecision(datosFirma));
            peticion.poner(CampoMensaje.ID_ORDEN, orden.getId())
                    .poner(CampoMensaje.DECISION, solicitud.getDecision().getCodigo())
                    .poner(CampoMensaje.MARCA_TIEMPO, marcaTiempo)
                    .poner(CampoMensaje.FIRMA, CriptoComun.aBase64(firma));
            AccesoProxyServicio.ponerSecreto(peticion, CampoMensaje.PIN, solicitud.getPin());
            Mensaje respuesta = sesion.solicitar(AccionPermitida.DECIDIR_ORDEN, peticion);
            try {
                return respuesta.getTexto(CampoMensaje.ESTADO_ORDEN);
            } finally {
                respuesta.limpiar();
            }
        } finally {
            peticion.limpiar();
            credenciales.borrarContrasena();
            solicitud.borrarPin();
        }
    }

    public List<FilaVista> listarBitacora(int limite) throws IOException {
        Mensaje respuesta = sesion.solicitar(AccionPermitida.LISTAR_BITACORA,
                new Mensaje().poner(CampoMensaje.LIMITE, limite));
        try {
            List<FilaVista> filas = new ArrayList<>();
            int total = Integer.parseInt(respuesta.getTexto(CampoMensaje.TOTAL));
            for (int i = 0; i < total; i++) {
                String prefijo = CampoMensaje.indexado(CampoMensaje.PREFIJO_REGISTRO_BITACORA, i, SIN_PREFIJO);
                String titulo = respuesta.getTexto(prefijo + CampoMensaje.ACCION) + SEPARADOR_TITULO
                        + respuesta.getTexto(prefijo + CampoMensaje.RESULTADO);
                filas.add(crearFila(respuesta, prefijo, titulo, CAMPOS_BITACORA));
            }
            return filas;
        } finally {
            respuesta.limpiar();
        }
    }

    public String auditarBitacora() throws IOException {
        Mensaje respuesta = sesion.solicitar(AccionPermitida.AUDITAR_BITACORA, new Mensaje());
        try {
            String resumen = REGISTROS_REVISADOS + respuesta.getTexto(CampoMensaje.REGISTROS_REVISADOS);
            if (CampoMensaje.SI.equals(respuesta.getTexto(CampoMensaje.ES_INTEGRA))) {
                return CADENA_INTEGRA + resumen;
            }
            return respuesta.getTexto(CampoMensaje.ALERTA) + SALTO_LINEA + resumen + SALTO_LINEA
                    + respuesta.getTexto(CampoMensaje.MOTIVO);
        } finally {
            respuesta.limpiar();
        }
    }

    private static FilaVista crearFila(Mensaje respuesta, String prefijo, String descripcionTitulo,
            String[] etiquetasYCampos) {
        String id = respuesta.getTexto(prefijo + CampoMensaje.ID);
        FilaVista fila = new FilaVista();
        fila.setId(id);
        fila.setTitulo(PREFIJO_ID + id + SEPARADOR_TITULO + descripcionTitulo);
        fila.setDetalle(describir(respuesta, prefijo, etiquetasYCampos));
        return fila;
    }

    private static String describir(Mensaje mensaje, String prefijo, String[] etiquetasYCampos) {
        StringBuilder salida = new StringBuilder();
        for (int i = 0; i < etiquetasYCampos.length; i += SIGUIENTE_PAR) {
            salida.append(etiquetasYCampos[i]).append(SEPARADOR_ETIQUETA)
                    .append(mensaje.getTexto(prefijo + etiquetasYCampos[i + SIGUIENTE_ELEMENTO]))
                    .append(SALTO_LINEA);
        }
        return salida.toString();
    }

    private static byte[] leerDocumento(Path ruta) throws IOException {
        byte[] datos = new byte[DocumentoRespaldo.TAMANO_MAXIMO_BYTES + 1];
        int total = SIN_BYTES;
        try (InputStream archivo = Files.newInputStream(ruta)) {
            int leidos = archivo.read(datos, total, datos.length - total);
            while (leidos != FIN_DE_FLUJO && total < datos.length) {
                total += leidos;
                leidos = archivo.read(datos, total, datos.length - total);
            }
            if (total == SIN_BYTES || total > DocumentoRespaldo.TAMANO_MAXIMO_BYTES) {
                throw new ValidacionExcepcion(TAMANO_RESPALDO_INVALIDO);
            }
            return Arrays.copyOf(datos, total);
        } finally {
            Arrays.fill(datos, BYTE_CERO);
        }
    }

    private static boolean esFirmaSolicitanteValida(Mensaje orden, byte[] firma) throws GeneralSecurityException {
        byte[] documento = orden.getBytes(CampoMensaje.DOCUMENTO);
        try {
            String hashDocumento = CriptoComun.sha256Hex(documento);
            if (!hashDocumento.equals(orden.getTexto(CampoMensaje.HASH_DOCUMENTO))) {
                return false;
            }
            byte[] llave = CriptoComun.desdeBase64(orden.getTexto(CampoMensaje.LLAVE_PUBLICA_SOLICITANTE));
            PublicKey llavePublica = KeyFactory.getInstance(ALGORITMO_LLAVE)
                    .generatePublic(new X509EncodedKeySpec(llave));
            DatosFirmaOrden datosFirma = new DatosFirmaOrden();
            datosFirma.setSolicitante(new NombreUsuario(orden.getTexto(CampoMensaje.SOLICITANTE)));
            datosFirma.setMonto(new Monto(orden.getTexto(CampoMensaje.MONTO)));
            datosFirma.setBeneficiario(new Beneficiario(orden.getTexto(CampoMensaje.BENEFICIARIO)));
            datosFirma.setDescripcion(new Descripcion(orden.getTexto(CampoMensaje.DESCRIPCION)));
            datosFirma.setHashDocumento(hashDocumento);
            datosFirma.setMarcaTiempo(MarcaTiempo.desdeMilisegundosAlmacenados(
                    Long.parseLong(orden.getTexto(CampoMensaje.MARCA_TIEMPO))));
            return FirmaRsaComun.verificar(llavePublica, DatosFirmadosComun.paraOrden(datosFirma), firma);
        } finally {
            Arrays.fill(documento, BYTE_CERO);
        }
    }
}
